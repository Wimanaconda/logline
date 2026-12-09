/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Configuration (docs/CONFIG-HISTORY.md, "The Configuration
   page"): the configuration history. Every change to the settings is a
   commit in a git repository on the host; the page shows them as a
   timeline, newest first, narrowed by kind or by text; a change opens in
   place with who, when and what, its diff (or everything since it, up to
   now), a restore of one item or of everything as of it after a dry run
   that lists what would change, and the push-only mirror. The page only
   shows what /api/config/* answers; the CLI is `logline config`. Built
   from the settings kit (kit.js): its howSteps strip and its timeline a
   day at a time, with this page's rows that open in place. Loaded after
   app.js and kit.js. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, fmtNum, fmtTime, fmtDate, ago, docLink } = L;
  const K = L;
  // Called through window.Logline each time, so a test can stand in for it.
  const api = (...a) => L.api(...a);
  const mono = (t) => el("span", { class: "kit-mono", text: t });
  const cap = (t) => String(t || "").replace(/^./, (x) => x.toUpperCase());

  // What the "Show" list narrows to: a folder or a file of the history.
  const KINDS = [["", "Every kind of setting"], ["inputs/", "Inputs"], ["sourcetypes/", "Sourcetypes"], ["dashboards/", "Dashboards"], ["searches/", "Saved searches and alerts"],
    ["users/", "Users"], ["roles/", "Roles"], ["sso.json", "SSO"], ["agent-groups/", "Collector groups"], ["agent-configs/", "Collector configurations"], ["agents/", "Collectors"],
    ["lookups/", "Lookups"], ["macros/", "Macros"], ["field-extractions/", "Field extractions"], ["destinations/", "Chat and paging"], ["mail.json", "Email"],
    ["retention.json", "Retention"], ["firewall.json", "Firewall"], ["resource-guard.json", "Resource protection"]];
  // configObject names a file for people: "dashboard ops", "the SSO settings".
  const KIND_LABEL = { inputs: "input", sourcetypes: "sourcetype", dashboards: "dashboard", users: "user", roles: "role", searches: "saved search",
    "agent-groups": "collector group", "agent-configs": "collector configuration", agents: "collector", lookups: "lookup", macros: "macro", "field-extractions": "field extraction",
    destinations: "destination", detections: "detection", baselines: "unusual-activity alert", "intel-feeds": "intel feed", "intel-lists": "intel list",
    "vuln-decisions": "vulnerability decision", "inbox-views": "inbox view" };
  const FILE_LABEL = { "sso.json": "the SSO settings", "README.md": "the README", "retention.json": "the retention policy", "mail.json": "the email settings",
    "firewall.json": "the firewall rules", "resource-guard.json": "resource protection", "cluster.json": "the cluster's nodes", "apps.json": "the installed apps",
    "intel-allowlist.json": "the intel allow-list", "intel-settings.json": "the threat intel settings", "vuln-settings.json": "the vulnerability settings",
    "inbox-settings.json": "the inbox settings", "detections-mapping.json": "the detections mapping" };
  function configObject(path) {
    if (FILE_LABEL[path]) return FILE_LABEL[path];
    const i = path.indexOf("/");
    if (i < 0) return path;
    let name = path.slice(i + 1).replace(/\.(json|csv)$/, "");
    try { name = decodeURIComponent(name); } catch (e) { /* shown as stored */ }
    return `${KIND_LABEL[path.slice(0, i)] || path.slice(0, i)} ${name}`;
  }
  const CHANGE = { A: ["Added", "ok", "plus"], M: ["Changed", "info", "refresh"], D: ["Removed", "error", "trash"] };
  const changeOf = (st) => CHANGE[st] || CHANGE.M;
  const restoreWord = (st) => st === "A" ? "comes back" : st === "D" ? "is removed" : "changes";
  const VIA = { session: "in the web UI", token: "with an API token", cli: "with logline on the host", import: "when the history started", report: "by a scheduled report" };

  const TIP = {
    version: "Each change has a short id, like a version number. logline config show <id> on the host shows the same change.",
    request: "The id of the request that made the change. The engine's own log (index=_internal) and the audit log carry it too.",
    users: "Accounts are left as they are unless you tick this. An account that comes back gets a new password, shown once; one that is removed loses its sessions and tokens.",
    before: "Puts this item back exactly as it was just before this change: this undoes the change for this item only.",
    after: "Puts this item back exactly as this change left it, undoing anything done to it since.",
    since: "Every difference between the settings right after this change and the settings now: what has changed since.",
    mirror: "A copy of the whole history on a git server you run (GitHub, GitLab, Gitea or your own). The engine pushes to it after every change; it never pulls and never overwrites.",
    deployKey: "A key the engine made for this mirror. Add it to the git server as a deploy key with write access, so the engine may push there.",
    hostKey: "The git server's own key. The engine checks it on every push, so another machine cannot pose as your server. You confirm it once, then it is pinned.",
  };

  // ---- the page --------------------------------------------------------------------------------
  const view = { kind: "", q: "", shown: 30, result: null };

  async function page(box, opts) {
    if (!(opts && opts.keepResult)) view.result = null;
    const [res, remote] = await Promise.all([api("/api/config/log?n=200" + (view.kind ? "&path=" + encodeURIComponent(view.kind) : "")), api("/api/config/remote")]);
    const head = K.pageHeader({
      title: "Configuration history", icon: "history", docs: "CONFIG-HISTORY.md",
      lead: "Every time someone changes a setting (an input, a dashboard, a user, a role, the SSO settings and more), Logline keeps a record of it: who made the change, when, and exactly what changed. Look back at any change, compare it, and put things back as they were.",
      actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => page(box, { keepResult: true }) })],
    });
    if (res.status === 404) {
      box.replaceChildren(el("div", { class: "kit-page cfg-page" }, head,
        el("div", { class: "kit-callouts" }, K.callout({ state: "error", title: "The configuration history is off.", text: "The engine found no git when it started." })),
        K.section({ id: "cfg-changes", title: "Changes", icon: "history", status: { state: "off", text: "Off" },
          children: K.emptyState({ art: "history", title: "Nothing is being recorded", text: "Install git on the host (sudo apt install git) and restart the engine; the first record takes the configuration as it stands." }) })));
      return;
    }
    if (!res.ok) return L.failed(box, res.body.error);
    const v = { box, st: res.body.status || {}, commits: res.body.commits || [], remote: remote.ok ? remote.body : null, remoteError: remote.ok ? "" : remote.body.error,
      reload: (o) => page(box, o) };
    box.replaceChildren(el("div", { class: "kit-page cfg-page" }, head,
      attention(v), howSteps(), cards(v), changesSection(v), mirrorSection(v)));
    if (opts && opts.open) {
      const item = box.querySelector(`[data-sha="${opts.open}"] .cfg-open`);
      if (item) item.click();
    }
  }

  function attention(v) {
    const st = v.st, items = [];
    if (st.ok === false) items.push(K.callout({ state: "error", title: "The last change was not recorded.", text: st.error || "See the engine's log." }));
    if (st.pending) items.push(K.callout({ state: "warn", title: `${st.pending} change${st.pending === 1 ? "" : "s"} waiting to be recorded.`, text: "The engine records them as soon as it can; nothing is lost meanwhile." }));
    return items.length ? el("div", { class: "kit-callouts" }, ...items) : null;
  }

  // howSteps: what the history is, as three numbered tiles.
  const howSteps = () => K.howSteps([
    { icon: "file", title: "A setting changes", text: "In this UI, through the API, or with logline on the host. Passwords, keys and tokens are never kept." },
    { icon: "history", title: "It is recorded", text: "As a version with who, when, how, and the lines that changed. Kept on this host and in its backups." },
    { icon: "restore", title: "You can go back", text: "Open a change to see it, compare it, or put one item or everything back. A restore is recorded too, so it can be undone." },
  ], { label: "How the history works" });

  // ---- the status row -----------------------------------------------------------------------------
  function cards(v) {
    const st = v.st, latest = v.commits[0];
    const count = st.commits || v.commits.length;
    const recorded = !st.head
      ? K.statusCard({ state: "off", stateText: "Empty", icon: "history", title: "Recorded changes", value: "None yet", detail: "The first change made here starts the history." })
      : K.statusCard({ state: st.ok === false ? "error" : "ok", stateText: st.ok === false ? "Failing" : "Recording", icon: "history", title: "Recorded changes",
        value: `${fmtNum(count)} change${count === 1 ? "" : "s"}`, detail: `The last one ${ago(st.last_commit)}${st.pending ? `; ${st.pending} waiting` : ""}.` });
    const last = latest ? K.statusCard({ state: "info", stateText: cap(ago(latest.at)), icon: "clock", title: "Latest change", value: titleOf(latest),
      detail: `${whoOf(latest)}, ${fmtDate(latest.at)}.`, action: { label: "See it", onClick: () => openItem(v, latest.sha) } }) : null;
    const r = v.remote;
    let mirror;
    if (!r) mirror = K.statusCard({ state: "off", stateText: "Unknown", icon: "cloud", title: "Copy elsewhere", value: "Not known", detail: v.remoteError || "" });
    else if (!r.url) mirror = K.statusCard({ state: "off", stateText: "Not set", icon: "cloud", title: "Copy elsewhere", value: "This host only",
      detail: "The history lives on this host and in its backups. A mirror keeps a copy on your own git server.", action: { label: "Set up a mirror", onClick: () => jump("cfg-mirror") } });
    else if (r.diverged || r.error) mirror = K.statusCard({ state: "warn", stateText: r.diverged ? "Stopped" : "Failing", icon: "cloud", title: "Copy elsewhere", value: mono(r.url),
      detail: r.diverged ? r.error : `The last push failed: ${r.error}`, action: { label: "Look at it", onClick: () => jump("cfg-mirror") } });
    else if (!pushed(r)) mirror = K.statusCard({ state: "warn", stateText: "Not pushed", icon: "cloud", title: "Copy elsewhere", value: mono(r.url), detail: "Nothing pushed yet.", action: { label: "Look at it", onClick: () => jump("cfg-mirror") } });
    else mirror = K.statusCard({ state: "ok", stateText: "In step", icon: "cloud", title: "Copy elsewhere", value: mono(r.url), detail: `Pushed ${ago(r.last_push)}.` });
    return K.statusRow([recorded, last, mirror]);
  }
  const pushed = (r) => r.last_push && !String(r.last_push).startsWith("0001-");
  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    n.scrollIntoView({ behavior: "smooth", block: "start" });
    const f = n.querySelector("input, select, button.primary");
    if (f) setTimeout(() => f.focus({ preventScroll: true }), 350);
  };
  function openItem(v, sha) {
    const n = v.box.querySelector(`[data-sha="${sha}"]`);
    if (!n) return;
    const b = n.querySelector(".cfg-open");
    if (b && b.getAttribute("aria-expanded") !== "true") b.click();
    n.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // ---- how a change reads -----------------------------------------------------------------------
  function titleOf(c) {
    const files = c.files || [];
    const [event, ...rest] = String(c.subject || "").split(" ");
    if (event === "config.import") return "The history started";
    if (event === "config.restore") return `Put back as of ${rest.join(" ") || "an earlier version"}`;
    if (c.subject === "changed outside logline") return "Changed outside Logline";
    if (files.length === 1) return `${changeOf(files[0].status)[0]} ${configObject(files[0].path)}`;
    // Several files from one change: its event says what it was.
    const m = /^([a-z_-]+)\.(create|update|delete)$/.exec(event);
    if (m && rest.length) return `${{ create: "Created", update: "Changed", delete: "Deleted" }[m[2]]} ${m[1].replace(/[_-]/g, " ")} ${rest.join(" ")}, ${files.length} items`;
    const kinds = [...new Set(files.map((f) => f.status))];
    const verb = kinds.length === 1 ? changeOf(kinds[0])[0] : "Changed";
    return `${verb} ${files.length} items`;
  }
  const whoOf = (c) => `${c.author && c.author !== "logline" ? c.author : "Logline itself"}${c.via ? " " + (VIA[c.via] || "via " + c.via) : ""}`;
  function stateOf(c) {
    const kinds = [...new Set((c.files || []).map((f) => f.status))];
    if (String(c.subject).startsWith("config.restore")) return ["info", "restore"];
    if (kinds.length === 1) { const ch = changeOf(kinds[0]); return [ch[1], ch[2]]; }
    return ["info", "refresh"];
  }
  const matches = (c, q) => !q || [c.subject, c.author, c.via, c.request_id, c.short, titleOf(c), ...(c.files || []).flatMap((f) => [f.path, configObject(f.path)])]
    .join(" ").toLowerCase().includes(q);

  // ---- the timeline -------------------------------------------------------------------------------
  function changesSection(v) {
    const list = el("div", { class: "cfg-list" });
    const count = el("p", { class: "kit-hint cfg-count", role: "status" });
    const kind = K.select({ options: KINDS, value: view.kind, onChange: (k) => { view.kind = k; view.shown = 30; v.reload({ keepResult: true }); } });
    const find = K.input({ type: "search", placeholder: "A name, a person, an id...", value: view.q });
    const draw = () => {
      const q = view.q.trim().toLowerCase();
      const rows = v.commits.filter((c) => matches(c, q));
      count.textContent = !v.commits.length ? "" : rows.length === v.commits.length ? `${fmtNum(rows.length)} change${rows.length === 1 ? "" : "s"}${v.commits.length >= 200 ? " (the latest 200)" : ""}.` : `${fmtNum(rows.length)} of ${fmtNum(v.commits.length)} changes match.`;
      if (!v.commits.length) return list.replaceChildren(K.emptyState({ art: "history", title: view.kind ? "No change of this kind yet" : "No change recorded yet",
        text: view.kind ? "Choose another kind, or every kind." : "Each change to a setting shows here as it is made." }));
      if (!rows.length) return list.replaceChildren(K.emptyState({ art: "empty", title: "No change matches", text: `Nothing matches "${view.q.trim()}".`,
        action: { label: "Clear the search", onClick: () => { view.q = ""; find.value = ""; draw(); } } }));
      list.replaceChildren(timeline(v, rows.slice(0, view.shown)));
      if (rows.length > view.shown) {
        const more = K.button(`Show ${Math.min(30, rows.length - view.shown)} more`, { kind: "ghost", size: "sm" });
        more.addEventListener("click", () => { view.shown += 30; draw(); });
        list.append(el("div", { class: "cfg-more" }, more));
      }
    };
    find.addEventListener("input", () => { view.q = find.value; view.shown = 30; draw(); });
    draw();
    v.resultBox = el("div", { class: "cfg-result" });
    if (view.result) v.resultBox.append(view.result);
    return K.section({ id: "cfg-changes", title: "Changes", icon: "history",
      status: v.st.ok === false ? { state: "error", text: "Not recording" } : { state: v.commits.length ? "ok" : "off", text: v.commits.length ? "Recording" : "Nothing yet" },
      intro: "Newest first. Open a change to see exactly what it did, compare it, or put things back as they were.",
      children: [v.resultBox,
        el("div", { class: "cfg-tools" },
          K.field({ label: "Show", control: kind }),
          K.field({ label: "Find", hint: "Searches names, people, ids and the request id.", control: find })),
        count, list] });
  }

  // The changes a day at a time, newest first as the history gives them.
  const timeline = (v, rows) => K.timeline({ items: rows.map((c) => ({ time: c.at, c })), byDay: true, sort: false, limit: Infinity, row: (x) => item(v, x.c) });

  function item(v, c) {
    const [state, ic] = stateOf(c);
    const files = c.files || [];
    const detail = el("div", { class: "cfg-detail", hidden: "" });
    const openBtn = K.button("See what changed", { size: "sm", icon: "next" });
    openBtn.classList.add("cfg-open");
    openBtn.setAttribute("aria-expanded", "false");
    const li = el("li", { class: "cfg-item is-" + state, "data-sha": c.sha },
      el("span", { class: "cfg-dot", "aria-hidden": "true" }, K.icon(ic, "sm")),
      el("div", { class: "cfg-body" },
        el("div", { class: "cfg-head" },
          el("span", { class: "cfg-title", text: titleOf(c) }),
          el("time", { class: "cfg-time", datetime: new Date(c.at).toISOString(), title: fmtTime(c.at), text: new Date(c.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) })),
        el("div", { class: "cfg-meta" }, el("span", { text: whoOf(c) }), el("span", { class: "cfg-sep", text: "·" }), mono(c.short), el("span", { class: "cfg-sep", text: "·" }), el("span", { class: "kit-muted", text: c.subject })),
        files.length > 1 ? el("ul", { class: "cfg-objs" }, ...files.slice(0, 4).map((f) => el("li", null, K.chip(changeOf(f.status)[1], changeOf(f.status)[0]), el("span", { text: configObject(f.path) }))),
          files.length > 4 ? el("li", { class: "kit-muted", text: `and ${files.length - 4} more` }) : null) : null,
        el("div", { class: "cfg-row-actions" }, openBtn),
        detail));
    openBtn.addEventListener("click", () => {
      const open = openBtn.getAttribute("aria-expanded") !== "true";
      openBtn.setAttribute("aria-expanded", String(open));
      openBtn.querySelector("span").textContent = open ? "Close" : "See what changed";
      li.classList.toggle("is-open", open);
      detail.hidden = !open;
      if (open && !detail.firstChild) fillDetail(v, c, detail);
    });
    return li;
  }

  // ---- one change, opened -----------------------------------------------------------------------
  function fillDetail(v, c, box) {
    const files = c.files || [];
    const users = K.checkRow({ label: "Include user accounts", desc: "Otherwise accounts stay as they are now.", tip: TIP.users });
    const plan = el("div", { class: "cfg-plan" });
    const run = (ref, paths) => planRestore(v, ref, paths, users.control.checked, plan);
    const facts = K.kvGrid([
      ["Version", el("span", { class: "cfg-k" }, mono(c.short), K.tip(TIP.version, "About the version"))],
      ["When", fmtTime(c.at)],
      ["Who", whoOf(c)],
      c.request_id ? ["Request", el("span", { class: "cfg-k" }, mono(c.request_id), el("a", { href: "#q=" + encodeURIComponent(`index=_internal request_id=${c.request_id}`) + "&earliest=-30d", text: "find it in the engine's log" }), K.tip(TIP.request, "About the request id"))] : null,
    ]);
    const note = c.body && c.body.replace(/^(Request-Id|Via): .*$/gm, "").trim() ? el("pre", { class: "cfg-note", text: c.body }) : null;
    const rows = files.map((f) => {
      const [word, state] = changeOf(f.status);
      return el("li", { class: "cfg-file" },
        el("div", { class: "cfg-file-name" }, K.chip(state, word), el("span", { class: "cfg-file-obj", text: configObject(f.path) }), mono(f.path)),
        el("div", { class: "cfg-file-actions" },
          f.status === "D" || f.status === "M" ? K.button(f.status === "D" ? "Bring it back" : "Undo this change", { size: "sm", icon: "restore", title: `Restore ${f.path} as of the change before this one`, onClick: () => run(c.sha + "~1", [f.path]) }) : null,
          f.status === "D" || f.status === "M" ? K.tip(TIP.before, "About undoing it") : null,
          K.button("Use this version", { size: "sm", kind: "ghost", title: `Restore ${f.path} as it was after this change`, onClick: () => run(c.sha, [f.path]) }),
          K.tip(TIP.after, "About this version")));
    });
    const diffBox = el("div", { class: "cfg-diff-box" });
    const showDiff = async (mode) => {
      diffBox.replaceChildren(el("p", { class: "kit-muted", text: "Loading the differences..." }));
      const res = await api(`/api/config/diff?from=${encodeURIComponent(c.sha)}` + (mode === "since" ? "&to=HEAD" : "") + (view.kind ? "&path=" + encodeURIComponent(view.kind) : ""));
      diffBox.replaceChildren(res.ok ? configDiff(res.body.diff, mode) : K.callout({ state: "error", text: res.body.error }));
    };
    const compare = K.segmented({ label: "Compare", value: "change", onChange: showDiff, options: [
      { value: "change", label: "What this change did", hint: "Against the version before it." },
      { value: "since", label: "Everything since", hint: "From this version up to now." }] });
    showDiff("change");
    box.replaceChildren(
      facts, note,
      el("div", { class: "kit-sub" }, K.icon("file"), `What changed (${files.length})`),
      el("ul", { class: "cfg-files" }, ...rows),
      el("div", { class: "kit-sub" }, K.icon("refresh"), "Compare"),
      el("div", { class: "cfg-compare" }, compare, K.tip(TIP.since, "About everything since")), diffBox,
      el("div", { class: "kit-sub" }, K.icon("restore"), "Put everything back to this point"),
      el("p", { class: "kit-hint cfg-para", text: "Puts every setting back as it was right after this change. You see the list of what would change first; nothing happens until you confirm, and the restore is itself recorded, so it can be undone the same way." }),
      users,
      el("div", { class: "kit-actions" }, K.button("Preview the restore", { kind: "primary", icon: "restore", onClick: () => run(c.sha, []) })),
      plan);
  }

  // configDiff colours a unified diff: file headers and hunks muted,
  // added lines green with +, removed red with -.
  function configDiff(text, mode) {
    if (!text || !text.trim()) return K.emptyState({ art: "done", title: "No difference", text: mode === "since" ? "Nothing has changed since this version." : "This change made no difference here." });
    const pre = el("pre", { class: "diff cfg-diff" }, ...text.split("\n").map((l) => {
      let cls = "";
      if (l.startsWith("+++") || l.startsWith("---") || l.startsWith("diff ") || l.startsWith("index ") || l.startsWith("new file") || l.startsWith("deleted file")) cls = "meta";
      else if (l.startsWith("@@")) cls = "hunk";
      else if (l.startsWith("+")) cls = "add";
      else if (l.startsWith("-")) cls = "del";
      return el("span", { class: cls, text: l + "\n" });
    }));
    return el("div", null,
      el("div", { class: "cfg-legend", "aria-hidden": "true" }, el("span", { class: "add", text: "+ added" }), el("span", { class: "del", text: "- removed" }), el("span", { class: "kit-muted", text: "unmarked lines are context" })),
      pre);
  }

  // planRestore runs the dry run and offers the restore itself.
  async function planRestore(v, ref, paths, users, plan) {
    plan.replaceChildren(el("p", { class: "kit-muted", text: "Working out what would change..." }));
    plan.scrollIntoView({ behavior: "smooth", block: "nearest" });
    const req = { ref, paths, users, dry_run: true };
    const res = await api("/api/config/restore", { body: req });
    if (!res.ok) { plan.replaceChildren(K.callout({ state: "error", text: res.body.error })); return; }
    const what = paths.length ? configObject(paths[0]) : "everything" + (users ? ", the accounts included" : ", the accounts left as they are");
    if (!res.body.changes || !res.body.changes.length) {
      plan.replaceChildren(K.callout({ state: "ok", title: "Nothing to do:", text: `${what} is already as it was at ${res.body.short}.` }));
      return;
    }
    const n = res.body.changes.length;
    const list = el("ul", { class: "cfg-files" }, ...res.body.changes.map((f) => el("li", { class: "cfg-file" },
      el("div", { class: "cfg-file-name" }, el("span", { class: "cfg-file-obj", text: configObject(f.path) }), el("span", { class: "kit-muted", text: restoreWord(f.status) }), mono(f.path)))));
    const notes = [];
    if (res.body.apply_needed) notes.push("Inputs or sourcetypes change: apply the Vector configuration on the Inputs page afterwards for them to take effect.");
    if (paths.some((p) => p.startsWith("users/")) || users) notes.push("An account that comes back gets a new password, shown once; an account that is removed loses its sessions and tokens.");
    if (paths.some((p) => p.startsWith("inputs/")) || !paths.length) notes.push("A HEC token that comes back gets a new secret, shown once; existing tokens keep theirs.");
    const go = K.button(`Restore ${n} ${n === 1 ? "file" : "files"} as of ${res.body.short}`, { kind: "primary danger", icon: "restore" });
    go.addEventListener("click", async () => {
      if (!confirm(`Restore ${what} as it was at ${res.body.short}? ${n} ${n === 1 ? "file changes" : "files change"}; the restore is itself a commit, so it can be undone the same way.`)) return;
      go.disabled = true;
      const r2 = await api("/api/config/restore", { body: { ref, paths, users } });
      if (!r2.ok) { plan.append(K.callout({ state: "error", text: r2.body.error })); go.disabled = false; return; }
      view.result = restoreResult(r2.body);
      await v.reload({ keepResult: true }); // the restore is a new commit
      const top = document.getElementById("cfg-changes");
      if (top) top.scrollIntoView({ behavior: "smooth", block: "start" });
    });
    plan.replaceChildren(el("div", { class: "cfg-plan-panel kit-rise" },
      el("h4", { class: "cfg-plan-title" }, K.icon("restore"), el("span", { text: `Restoring ${what} as of ${res.body.short} would:` })),
      list, ...notes.map((t) => el("p", { class: "kit-hint cfg-para", text: t })),
      el("div", { class: "kit-actions" }, go, el("span", { class: "kit-hint", text: "You are asked once more before anything changes." }))));
  }

  function secretBox(label, secret, note) {
    const code = el("code", { class: "cfg-secret-value", text: secret });
    const copy = K.button("Copy", { size: "sm", icon: "copy", onClick: async () => { try { await navigator.clipboard.writeText(secret); copy.querySelector("span").textContent = "Copied"; } catch (e) { /* select it by hand */ } } });
    return el("div", { class: "cfg-secret" }, el("strong", { text: label }), el("div", { class: "cfg-secret-row" }, code, copy), el("p", { class: "kit-hint", text: note }));
  }

  function restoreResult(r) {
    const done = { label: "Done", onClick: () => { view.result = null; const b = document.querySelector(".cfg-result"); if (b) b.replaceChildren(); } };
    const out = [K.callout({ state: "ok", title: "Restored.", text: `${r.changes.length} ${r.changes.length === 1 ? "file" : "files"} as of ${r.short}. The restore is the newest change below.`, action: done })];
    for (const [name, pw] of Object.entries(r.new_passwords || {}))
      out.push(secretBox(`Temporary password for ${name}:`, pw, "The account is disabled until you enable it on the Users page; they must change the password at first sign-in. It is not stored and cannot be shown again."));
    for (const [input, tokens] of Object.entries(r.new_tokens || {}))
      for (const [name, secret] of Object.entries(tokens))
        out.push(secretBox(`New secret of the HEC token ${name} on ${input}:`, secret, "Give it to the senders; it is not stored in the history and cannot be shown again."));
    for (const w of r.warnings || []) out.push(K.callout({ state: "warn", text: w }));
    if (r.apply_needed) out.push(K.callout({ state: "warn", title: "One more step:", text: el("span", null, "inputs or sourcetypes changed: ", el("a", { href: "#inputs", text: "apply the Vector configuration on the Inputs page" }), " for the restore to take effect there.") }));
    return el("div", { class: "kit-callouts cfg-result-panel" }, ...out);
  }

  // ---- the mirror -------------------------------------------------------------------------------
  function mirrorSection(v) {
    const body = el("div");
    const sec = K.section({ id: "cfg-mirror", title: "Keep a copy on your git server", icon: "cloud",
      status: mirrorState(v.remote),
      intro: el("span", null, "A push-only copy of the history, so it survives this host. ", K.tip(TIP.mirror, "About the mirror")),
      children: [body] });
    drawMirror(body, v.remote, v.remoteError, (r) => { const chip = sec.querySelector(".kit-sec-head .kit-chip"); if (chip) chip.replaceWith(K.chip(mirrorState(r).state, mirrorState(r).text)); });
    return sec;
  }
  function mirrorState(r) {
    if (!r) return { state: "off", text: "Unknown" };
    if (!r.url) return { state: "off", text: "Not set" };
    if (r.diverged) return { state: "warn", text: "Stopped" };
    if (r.error) return { state: "warn", text: "Failing" };
    return pushed(r) ? { state: "ok", text: "In step" } : { state: "warn", text: "Not pushed yet" };
  }

  async function redrawMirror(body, onState) {
    const res = await api("/api/config/remote");
    drawMirror(body, res.ok ? res.body : null, res.ok ? "" : res.body.error, onState);
    if (res.ok && onState) onState(res.body);
  }

  function drawMirror(body, r, error, onState) {
    if (!r) { body.replaceChildren(K.callout({ state: "error", text: error || "unavailable" })); return; }
    const parts = [];
    if (r.url) {
      const state = r.diverged ? el("span", { class: "cfg-k" }, K.chip("warn", "Stopped"), el("span", { text: r.error }))
        : r.error ? el("span", { class: "cfg-k" }, K.chip("warn", "Failing"), el("span", { text: `the last push failed: ${r.error}` }))
        : !pushed(r) ? el("span", { class: "kit-muted", text: "Nothing pushed yet" })
        : el("span", { class: "cfg-k" }, K.chip("ok", "Pushed"), el("span", { text: `${ago(r.last_push)} (${String(r.pushed || "").slice(0, 12)})` }));
      parts.push(K.kvGrid([["Remote", mono(r.url)], ["State", state],
        r.host_key ? ["Server key", el("span", { class: "cfg-k" }, mono(r.host_key), el("span", { class: "kit-muted", text: "pinned" }), K.tip(TIP.hostKey, "About the server key"))] : null]));
    } else parts.push(el("ol", { class: "cfg-how-mini" },
      el("li", { text: "Make an empty repository on your git server." }),
      el("li", { text: "Give its SSH address below and press Mirror the history." }),
      el("li", { text: "Confirm the server's key, then add the deploy key the page shows to the repository, with write access." })));
    if (r.public_key) parts.push(el("div", { class: "cfg-key" }, el("div", { class: "kit-label cfg-k" }, "Deploy key", K.tip(TIP.deployKey, "About the deploy key")),
      el("code", { class: "deploy-key cfg-key-value", text: r.public_key }),
      K.button("Copy", { size: "sm", icon: "copy", onClick: async (e) => { try { await navigator.clipboard.writeText(r.public_key); e.currentTarget.querySelector("span").textContent = "Copied"; } catch (err) { /* select it by hand */ } } })));
    const url = K.input({ required: "", placeholder: "git@github.com:org/logline-config.git", value: r.url || "" });
    const hostKey = K.input({ placeholder: "SHA256:... (after the first try)" });
    const msg = el("div");
    const save = K.button(r.url ? "Set the mirror" : "Mirror the history", { kind: "primary", type: "submit", icon: "cloud" });
    const form = el("form", { class: "kit-form cfg-mirror-form", autocomplete: "off" },
      el("div", { class: "kit-grid two" },
        K.field({ label: r.url ? "Change the remote" : "Remote", control: url, hint: el("span", null, "An SSH address (", el("code", { text: "git@host:org/repo.git" }), " or ", el("code", { text: "ssh://git@host:port/org/repo.git" }), ") or an absolute path on the host. HTTPS is not accepted.") }),
        K.field({ label: "Server key to accept", tip: TIP.hostKey, control: hostKey, hint: "Leave empty the first time: the page shows the server's keys to choose from." })),
      el("div", { class: "kit-actions" }, save, el("span", { class: "kit-spacer" }),
        r.url ? K.button("Remove the mirror", { kind: "ghost danger", icon: "trash", onClick: async () => {
          if (!confirm(`Stop mirroring to ${r.url}? The deploy key is kept.`)) return;
          const d = await api("/api/config/remote", { method: "DELETE" });
          if (!d.ok) { msg.replaceChildren(K.callout({ state: "error", text: d.body.error })); return; }
          redrawMirror(body, onState);
        } }) : null),
      msg);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      save.disabled = true;
      msg.replaceChildren(el("p", { class: "kit-muted", text: "Reaching the server and pushing..." }));
      const put = await api("/api/config/remote", { method: "PUT", body: { url: url.value.trim(), accept_host_key: hostKey.value.trim() } });
      save.disabled = false;
      if (put.status === 409 && put.body.kind === "host_key") {
        msg.replaceChildren(el("div", { class: "cfg-hostkeys kit-rise" },
          K.callout({ state: "info", title: "Confirm the server's key.", text: `${put.body.host} presents these keys. Check one against what the server publishes, then accept it.` }),
          el("ul", { class: "cfg-files" }, ...(put.body.keys || []).map((k) => el("li", { class: "cfg-file" },
            el("div", { class: "cfg-file-name" }, mono(`${k.type} ${k.fingerprint}`)),
            el("div", { class: "cfg-file-actions" }, K.button("Accept", { size: "sm", kind: "primary", icon: "check", onClick: () => { hostKey.value = k.fingerprint; form.requestSubmit(); } }))))),
          put.body.public_key ? el("div", { class: "cfg-key" }, el("div", { class: "kit-label", text: "The deploy key to add on the server, with write access" }), el("code", { class: "deploy-key cfg-key-value", text: put.body.public_key })) : ""));
        return;
      }
      if (!put.ok) { msg.replaceChildren(K.callout({ state: "error", text: put.body.error })); return; }
      await redrawMirror(body, onState);
      if (put.body.error) {
        const m = body.querySelector(".cfg-mirror-form > div:last-child");
        if (m) m.replaceChildren(K.callout({ state: "warn", text: "The first push failed; once the deploy key is on the server the engine pushes on its own." }));
      }
    });
    parts.push(el("div", { class: "kit-sub" }, K.icon("cloud"), r.url ? "Change it" : "Set it up"), form,
      el("p", { class: "kit-hint cfg-para" }, "It never force-pushes and never pulls. More in ", docLink("CONFIG-HISTORY.md", "the guide"), "."));
    body.replaceChildren(...parts);
  }

  window.LoglineConfig = { page: (box) => page(box) };
})();
