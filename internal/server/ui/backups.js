/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Backups (docs/BACKUP.md, "From the UI"). The page reads the
   state the root commands leave for it (GET /api/backups: the index, the
   status, the schedule, the last check of the target in the nightly
   backup's sandbox, the verifications) and runs every change as a
   logline command through the root helper (ops.js's run and its job
   panels), so what it does is what the CLI does, word for word. Built
   from the settings kit (kit.js): the header, a row of status cards
   that say what is set up and what is not, then one section per job.
   Loaded after ops.js and kit.js. */
(function () {
  "use strict";
  const L = window.Logline, O = window.LoglineOps;
  const { el, api, fmtNum, fmtDate, ago, fmtBytes } = L;
  const { run, recent, copyBlock } = O;
  const K = L; // the kit's helpers (kit.js) are on window.Logline

  const OPS = ["backup", "backup-seal", "backup-verify", "restore-check", "restore", "backup-list-remote", "backup-target-set", "backup-target-try",
    "backup-target-test", "backup-target-none", "backup-target-clear", "backup-passphrase-generate", "backup-passphrase-set", "backup-keep", "backup-schedule"];
  const KINDS = { s3: "S3-compatible bucket", path: "Directory on this host", sftp: "Another host over SFTP" };
  const remoteKind = (k) => k === "s3" || k === "sftp";
  const realTarget = (k) => k === "s3" || k === "path" || k === "sftp";
  const when = (t) => (t && !String(t).startsWith("0001-") ? t : null);
  const on = (c) => (c.control.checked ? "true" : "");
  const sh = (s) => (/^[A-Za-z0-9_./:@%+=-]+$/.test(s) ? s : "'" + String(s).replace(/'/g, "'\\''") + "'");
  const contents = (e) => !e ? "" : !e.clickhouse ? "files only" : e.base ? "an increment" : "a complete copy";
  const mono = (t) => el("span", { class: "kit-mono", text: t });
  const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());

  // The words of the tips: what each option does, in a sentence or two.
  const TIP = {
    filesOnly: "Saves the settings and the engine's own data, but not the events. Small and quick: take one before you change a setting.",
    full: "Copies the whole events table instead of only what changed since the last backup. Slower and bigger, and the next backups build on it.",
    localOnly: "Keeps this backup on this host only and does not copy it to the target.",
    sandbox: "The nightly backup runs locked down by systemd and may write to a few places only. Test checks the target from inside that sandbox too, so a target that passes now also works at night.",
    seal: "Sealing encrypts a copy with the backup passphrase before it leaves this host. Nobody can open a sealed copy without the passphrase, you included.",
    passphrase: "The key that seals the copies at the target. It is kept on this host in /etc/logline/backup-passphrase and never shown on this page.",
    replace: "Makes a new passphrase. Copies sealed with the old one still need the old one to open, so keep it.",
    targetFilesOnly: "Copies the settings archive to the target but leaves the events table's backup on this host. For a small or slow target.",
    prefix: "A folder inside the bucket, so several hosts can share one bucket.",
    endpoint: "Leave empty for Amazon S3. For MinIO, Ceph, Wasabi or another S3-compatible store, give its address.",
    secret: "Stored encrypted with this host's master key and never shown again.",
    hostKey: "The fingerprint of that host's SSH key; it stops another machine from posing as your backup host. The first Test prints it: check it on that host, then paste it here.",
    privateKey: "An unencrypted key in PEM form. Leave it empty to sign in with the password.",
    keep: "How many nightly backups to keep. The oldest goes when a new one is made.",
    at: "The time on the host's clock. The backup starts up to 30 minutes later, at random, so many hosts do not start together.",
    verify: "Reads the backup back in full and checks it against its manifest, with every backup it builds on. Nothing changes.",
    dryRun: "Reads the whole backup and checks it, then stops: nothing on this host changes.",
  };

  async function page(box) {
    const [r, opsR] = await Promise.all([api("/api/backups"), api("/api/ops")]);
    if (!r.ok) return L.failed(box, r.body.error);
    const b = r.body;
    const helper = opsR.ok ? opsR.body : null;
    const view = { box, b, helper, out: el("div", { class: "bk-out" }), restore: el("div"), reload: () => page(box) };
    box.replaceChildren(el("div", { class: "kit-page bk-page" },
      K.pageHeader({
        title: "Backups", icon: "archive", docs: "BACKUP.md",
        lead: "Copies of this host's settings, its own data and the events, taken every night. Here you take one now, choose where the copies go, and bring one back.",
        actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => view.reload() })],
      }),
      attention(view),
      cards(view),
      nowSection(view),
      targetSection(view),
      scheduleSection(view),
      restoreSection(view),
      passSection(view),
      historySection(view)));
  }

  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    if (n.setOpen && !n.classList.contains("is-open")) n.setOpen(true);
    n.scrollIntoView({ behavior: "smooth", block: "start" });
    const f = n.querySelector("input:not([type=hidden]), select, textarea, button.primary");
    if (f) setTimeout(() => f.focus({ preventScroll: true }), 350);
  };

  // ---- what needs attention ----------------------------------------------------------------
  // Most important first, each with its way out.
  function attention(v) {
    const b = v.b, st = b.status || {}, c = b.check, items = [];
    if (v.helper && !v.helper.available)
      items.push({ state: "warn", title: "Nothing can run from this page.", text: v.helper.error || "The root helper is not running on this host." });
    const lastFail = when(st.last_failure), lastOK = when(st.last_ok);
    // A failed copy that a check of the target has passed since is on its
    // way out: the next nightly run copies what the target lacks.
    const fixedSince = c && c.ok && lastFail && new Date(c.time) > new Date(lastFail);
    const since = fixedSince ? ` The target has passed its check in the nightly backup's sandbox since (${ago(c.time)}); the next backup copies whatever the target lacks.` : "";
    if (lastFail && (!lastOK || new Date(lastFail) > new Date(lastOK)))
      items.push({ state: fixedSince ? "warn" : "error", title: "The last backup failed.", text: `${ago(lastFail)}: ${st.last_failure_error || st.error || "see the steps under History"}.${since}`, action: { label: "Back up now", icon: "play", onClick: () => backupNow(v) } });
    else if (st.copy_error)
      items.push({ state: fixedSince ? "warn" : "error", title: "The copy to the target failed.", text: `The last backup worked on this host, but its copy to ${st.copy || "the target"} failed: ${st.copy_error}.${since}`, action: fixedSince ? { label: "Back up now", icon: "play", onClick: () => backupNow(v) } : null });
    if (c && !c.ok)
      items.push({ state: "error", title: "The nightly backup cannot reach the target.", text: c.error, action: { label: "Test it again", icon: "refresh", onClick: () => testTarget(v) } });
    if (!b.target)
      items.push({ state: "warn", title: "Backups stay on this host alone.", text: "A lost disk or host takes them too.", action: { label: "Choose a target", onClick: () => jump("bk-target") } });
    if (realTarget(b.target) && !b.encrypted)
      items.push({ state: "warn", title: "The copies at the target are not encrypted.", text: remoteKind(b.target) ? "Whoever reads the target reads every secret of this install." : "", action: { label: "Set a passphrase", onClick: () => jump("bk-pass") } });
    const plain = (b.backups || []).find((e) => e.copied);
    if (b.encrypted && plain && !plain.encrypted)
      items.push({ state: "warn", title: "The newest copy at the target is not sealed.", text: `${plain.name} was made before the passphrase was set.`, action: { label: "Seal it now", icon: "lock", onClick: () => seal(v) } });
    if (!items.length) return null;
    return el("div", { class: "kit-callouts" }, ...items.map((x) => K.callout(x)));
  }

  // ---- the status row ------------------------------------------------------------------------
  // Five tiles: the last backup, the events table, the target, the
  // schedule and the space here; each says what is set up, and offers
  // the one step when something needs doing.
  function cards(v) {
    const b = v.b, st = b.status || {}, c = b.check, list = b.backups || [];
    const newest = list[0];
    // A host upgraded from before the status kept its last success has
    // nightly backups but no record: the newest nightly backup here is it.
    const nightly = list.find((e) => /^logline-/.test(e.name || ""));
    const lastOK = when(st.last_ok) || (nightly ? when(nightly.time) : null), lastFail = when(st.last_failure);
    const okName = st.last_ok_name || (nightly ? nightly.name : "");
    const okT = lastOK ? new Date(lastOK) : null, failT = lastFail ? new Date(lastFail) : null;
    const now = () => ({ label: "Back up now", icon: "play", onClick: () => backupNow(v) });

    // The last backup.
    let last;
    const okEntry = list.find((e) => e.name === okName);
    const okLine = okName ? `${okName}${okEntry ? `, ${fmtBytes(okEntry.size)}, ${contents(okEntry)}` : ""}.` : "";
    if (!okT) last = K.statusCard({ state: "off", stateText: "None yet", icon: "archive", title: "Last backup", value: "None yet",
      detail: "The nightly timer takes the first one, or take one now.", action: now() });
    else if (failT && failT > okT) last = K.statusCard({ state: "error", stateText: "Failed", icon: "archive", title: "Last backup", value: cap(ago(lastOK)),
      detail: `That one worked; the try ${ago(lastFail)} failed: ${st.last_failure_error || "see History"}.`, action: now() });
    else if (failT && +failT === +okT) last = K.statusCard({ state: "warn", stateText: "Copy failed", icon: "archive", title: "Last backup", value: cap(ago(lastOK)),
      detail: `Made on this host but not copied: ${st.last_failure_error || st.copy_error || "see History"}.`, action: now() });
    else last = K.statusCard({ state: "ok", stateText: "Working", icon: "archive", title: "Last backup", value: cap(ago(lastOK)), detail: okLine });

    // The events table: in the newest backup or not.
    let events;
    const lastFull = when(st.last_full);
    if (!newest) events = K.statusCard({ state: "off", stateText: "Not yet", icon: "database", title: "Events", value: "Not saved yet", detail: "The first backup copies the events table." });
    else if (newest.clickhouse) events = K.statusCard({ state: "ok", stateText: "Included", icon: "database", title: "Events", value: newest.base ? "Changes saved" : "Full copy",
      detail: newest.base ? `The newest backup has the events that changed since ${newest.base}.` : "The newest backup has a complete copy of the events table." });
    else events = K.statusCard({ state: "warn", stateText: "Left out", icon: "database", title: "Events", value: "Files only",
      detail: `The newest backup left the events out.${lastFull ? ` The last one with them is from ${ago(lastFull)}.` : ""}`, action: { label: "Back up with events", icon: "play", onClick: () => backupNow(v) } });

    // The target.
    let target;
    if (!b.target) target = K.statusCard({ state: "warn", stateText: "Not set", icon: "cloud", title: "Target", value: "This host only",
      detail: "A lost disk takes the backups with it. Choose a bucket, a share or another host.", action: { label: "Choose a target", onClick: () => jump("bk-target") } });
    else if (b.target === "none") target = K.statusCard({ state: "off", stateText: "Off by choice", icon: "cloud", title: "Target", value: "This host only",
      detail: "Kept on this host on purpose.", action: { label: "Choose a target", onClick: () => jump("bk-target") } });
    else {
      const space = c && c.total ? K.meter({ used: c.total - c.free, total: c.total, format: fmtBytes, text: `${fmtBytes(c.free)} free there` }) : null;
      const where = `${KINDS[b.target]}.`;
      if (c && !c.ok) target = K.statusCard({ state: "error", stateText: "Unreachable", icon: "cloud", title: "Target", value: mono(b.location),
        detail: `The nightly backup cannot use it (${ago(c.time)}): ${c.error}`, action: { label: "Test again", icon: "refresh", onClick: () => testTarget(v) } });
      else if (!c) target = K.statusCard({ state: "warn", stateText: "Not checked", icon: "cloud", title: "Target", value: mono(b.location),
        detail: `${where} Not checked from the nightly backup's sandbox yet.`, action: { label: "Test now", onClick: () => testTarget(v) } });
      else if (!b.encrypted) target = K.statusCard({ state: "warn", stateText: "Not sealed", icon: "cloud", title: "Target", value: mono(b.location),
        detail: `${where} Reachable, checked ${ago(c.time)}, but the copies there are not encrypted.`, extra: space, action: { label: "Set a passphrase", onClick: () => jump("bk-pass") } });
      else target = K.statusCard({ state: "ok", stateText: "Reachable", icon: "cloud", title: "Target", value: mono(b.location),
        detail: `${where} Sealed, and checked from the nightly backup's sandbox ${ago(c.time)}.`, extra: space });
    }

    // The schedule.
    const sch = b.schedule;
    const schedule = sch ? K.statusCard({ state: "ok", stateText: "Nightly", icon: "clock", title: "Next backup", value: untilText(sch.next_from),
      detail: `Every night at ${sch.at} host time (between ${hhmm(sch.next_from)} and ${hhmm(sch.next_to)} your time).${b.keep ? ` Keeps ${b.keep}.` : ""}` })
      : K.statusCard({ state: "off", stateText: "Not scheduled", icon: "clock", title: "Next backup", value: "Not scheduled",
        detail: "The nightly timer (logline-backup.timer) is not installed on this host.", action: { label: "Set a time", onClick: () => jump("bk-schedule") } });

    // The space here.
    const total = list.reduce((n, e) => n + (e.size || 0), 0);
    const count = `${list.length} backup${list.length === 1 ? "" : "s"}, ${fmtBytes(total)}`;
    let space;
    if (b.local && b.local.total) {
      const used = 1 - b.local.free / b.local.total;
      const s = used >= 0.9 ? "error" : used >= 0.8 ? "warn" : "ok";
      space = K.statusCard({ state: s, stateText: s === "ok" ? "Room" : s === "warn" ? "Filling" : "Nearly full", icon: "disk", title: "Space here",
        value: `${fmtBytes(b.local.free)} free`, detail: list.length ? `${count} of archives in /var/lib/logline/backups.` : b.indexed ? "No backups here yet." : "",
        extra: K.meter({ used: b.local.total - b.local.free, total: b.local.total, format: fmtBytes }),
        action: s === "ok" ? null : { label: "Keep fewer", onClick: () => jump("bk-schedule") } });
    } else space = K.statusCard({ state: "off", stateText: "Unknown", icon: "disk", title: "Space here", value: list.length ? count : "No backups",
      detail: list.length ? "The free space of this disk is not known." : b.indexed ? "None yet." : "Not known yet: the next backup writes the list this page reads." });
    return K.statusRow([last, events, target, schedule, space]);
  }

  function untilText(iso) {
    const ms = new Date(iso) - Date.now();
    if (ms <= 0) return "Due now";
    const h = Math.floor(ms / 3600000), m = Math.round((ms % 3600000) / 60000);
    return h ? `In ${h} h ${m} min` : `In ${m} min`;
  }
  const hhmm = (iso) => { const d = new Date(iso); return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"); };

  // ---- Back up now -----------------------------------------------------------------------------
  function nowSection(v) {
    const b = v.b;
    const files = K.checkRow({ label: "Files only", desc: "Leave the events table out.", tip: TIP.filesOnly, name: "files_only" });
    const full = K.checkRow({ label: "Full copy", desc: "Copy the whole events table, not only the changes.", tip: TIP.full, name: "full" });
    const local = K.checkRow({ label: "This host only", desc: "Do not copy it to the target.", tip: TIP.localOnly, name: "local_only" });
    // Files only leaves the events table out, so a full copy of it means
    // nothing then; ticking one clears the other (#456).
    files.control.addEventListener("change", () => { if (files.control.checked) full.control.checked = false; });
    full.control.addEventListener("change", () => { if (full.control.checked) files.control.checked = false; });
    const nowBtn = K.button("Back up now", { kind: "primary", size: "lg", icon: "play" });
    nowBtn.addEventListener("click", async () => {
      nowBtn.disabled = true;
      await backupNow(v, { files_only: on(files), full: on(full), local_only: on(local) });
      nowBtn.disabled = false;
    });
    const go = el("div", { class: "bk-go" },
      el("div", { class: "bk-go-main" }, nowBtn,
        el("p", { class: "kit-hint", text: "Runs on the host as sudo logline backup: it carries on if you leave this page." })),
      el("div", { class: "bk-go-side" },
        realTarget(b.target) && b.encrypted ? K.button("Seal at the target", { icon: "lock", title: "logline backup seal: copy the newest backup to the target again, encrypted with the passphrase, with every backup it rests on", onClick: () => seal(v) }) : null,
        realTarget(b.target) ? K.button("Test the target", { icon: "refresh", onClick: () => testTarget(v) }) : null));
    return K.section({ id: "bk-now", title: "Back up now", icon: "play",
      intro: "Take a backup at once: the settings, the engine's data and the events, checked, then copied to the target.",
      children: [go, el("div", { class: "kit-sub" }, "Options"), el("div", { class: "kit-checks bk-opts" }, files, full, local), v.out] });
  }

  async function backupNow(v, params) {
    const p = run(v.out, "backup", params || {});
    v.out.scrollIntoView({ behavior: "smooth", block: "nearest" });
    const j = await p;
    if (j) v.reload().then(() => keepOutput(v, j));
  }

  // After a reload, the finished job's panel stays where it was.
  function keepOutput(v, j) {
    if (!j || !j.id) return;
    const panel = O.jobPanel(j);
    v.out.replaceChildren(panel.node);
    O.follow(j, panel);
  }

  async function testTarget(v) {
    const j = await run(v.out, "backup-target-test", {});
    v.out.scrollIntoView({ behavior: "smooth", block: "nearest" });
    if (j) v.reload().then(() => keepOutput(v, j));
  }
  async function seal(v, name) {
    if (!confirm(`Copy ${name || "the newest backup"} to the target again, encrypted, with every backup it rests on? The plain copies there are replaced.`)) return;
    const j = await run(v.out, "backup-seal", name ? { name } : {});
    v.out.scrollIntoView({ behavior: "smooth", block: "nearest" });
    if (j) v.reload().then(() => keepOutput(v, j));
  }
  async function verify(v, name, remote, box) {
    const j = await run(box || v.out, "backup-verify", { name, remote: remote ? "true" : "" });
    (box || v.out).scrollIntoView({ behavior: "smooth", block: "nearest" });
    if (j && !remote) v.reload().then(() => keepOutput(v, j));
    return j;
  }

  // ---- where backups go --------------------------------------------------------------------------
  function targetState(b) {
    const c = b.check;
    if (!b.target) return { state: "warn", text: "Not set" };
    if (b.target === "none") return { state: "off", text: "This host only" };
    if (c && !c.ok) return { state: "error", text: "Unreachable" };
    if (!c) return { state: "warn", text: "Not checked" };
    return b.encrypted ? { state: "ok", text: "Set up" } : { state: "warn", text: "Not sealed" };
  }

  function targetSection(v) {
    const b = v.b;
    let kind = realTarget(b.target) ? b.target : "path";
    const seg = K.segmented({ name: "bk-kind", label: "Kind of target", value: kind, onChange: (k) => { kind = k; show(); },
      options: [
        { value: "path", label: KINDS.path, icon: "folder", hint: "A mounted share or a second disk." },
        { value: "s3", label: KINDS.s3, icon: "cloud", hint: "Amazon S3, MinIO, Wasabi and the like." },
        { value: "sftp", label: KINDS.sftp, icon: "server", hint: "Any server you can reach over SSH." },
      ] });
    const text = (attrs) => K.input(attrs);
    const f = {
      bucket: text({ placeholder: "my-logline-backups" }), prefix: text({ placeholder: "hosts/log-01" }),
      endpoint: text({ placeholder: "https://s3.example.net" }), region: text({ placeholder: "us-east-1" }),
      access_key: text(), secret_key: K.input({ type: "password", autocomplete: "new-password" }),
      path: text({ placeholder: "/mnt/backups" }), sftp_path: text({ placeholder: "/srv/backups/log-01" }),
      host: text({ placeholder: "backup.example.net" }), port: text({ placeholder: "22", inputmode: "numeric" }),
      user: text({ placeholder: "logline" }), password: K.input({ type: "password", autocomplete: "new-password" }),
      private_key: el("textarea", { class: "secret-text", spellcheck: "false", placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----" }),
      host_key: text({ placeholder: "SHA256:..." }),
    };
    if (b.target === "path") f.path.value = b.location || "";
    const filesOnly = K.checkRow({ label: "Copy the archive only", desc: "Leave the events table's backup on this host.", tip: TIP.targetFilesOnly, name: "files_only" });
    const F = K.field;
    const groups = {
      s3: el("div", { class: "kit-grid" }, F({ label: "Bucket", control: f.bucket }), F({ label: "Prefix", hint: "Optional.", tip: TIP.prefix, control: f.prefix }),
        F({ label: "Endpoint", hint: "Empty for Amazon S3.", tip: TIP.endpoint, control: f.endpoint }), F({ label: "Region", control: f.region }),
        F({ label: "Access key id", control: f.access_key }), F({ label: "Secret key", tip: TIP.secret, control: f.secret_key })),
      path: el("div", { class: "kit-grid two" }, F({ label: "Directory", control: f.path, wide: true,
        hint: "Absolute; spaces are fine. Not under /tmp, and best not on the disk the data is on." })),
      sftp: el("div", { class: "kit-grid" }, F({ label: "Host", control: f.host }), F({ label: "Port", control: f.port }), F({ label: "Account", control: f.user }),
        F({ label: "Directory on that host", control: f.sftp_path }), F({ label: "Password", hint: "Or a private key below.", tip: TIP.secret, control: f.password }),
        F({ label: "Host key", tip: TIP.hostKey, hint: "On that host: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", control: f.host_key }),
        F({ label: "Private key (PEM, unencrypted)", tip: TIP.privateKey, control: f.private_key, wide: true })),
    };
    const passNote = el("div");
    const show = () => {
      for (const [k, g] of Object.entries(groups)) g.hidden = k !== kind;
      passNote.replaceChildren(remoteKind(kind) && !b.encrypted ? K.callout({ state: "warn", title: "A passphrase comes first.",
        text: "A target off this host is saved only once the host has a backup passphrase, so its copies are encrypted from the first one. Test works without it.",
        action: { label: "Set a passphrase", onClick: () => jump("bk-pass") } }) : "");
    };
    show();
    const out = el("div"), hint = el("div");
    const params = () => {
      const p = { type: kind, files_only: on(filesOnly) };
      if (kind === "s3") for (const n of ["bucket", "prefix", "endpoint", "region", "access_key", "secret_key"]) p[n] = f[n].value.trim();
      if (kind === "path") p.path = f.path.value.trim();
      if (kind === "sftp") {
        for (const n of ["host", "port", "user", "host_key"]) p[n] = f[n].value.trim();
        p.path = f.sftp_path.value.trim();
        if (f.private_key.value.trim()) p.private_key = f.private_key.value; else p.password = f.password.value;
      }
      return p;
    };
    const fingerprint = () => {
      // The first try at an SFTP host prints its key's fingerprint, to be
      // checked there; offer it for the next try.
      const m = /(SHA256:[A-Za-z0-9+/=]+)/.exec(out.textContent || "");
      if (kind === "sftp" && m && !f.host_key.value) {
        hint.replaceChildren(K.callout({ state: "info", title: "Check the host's key.",
          text: `The host presents ${m[1]}. Check it on that host (ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub), then use it and test again.`,
          action: { label: "Use it", onClick: () => { f.host_key.value = m[1]; hint.replaceChildren(); } } }));
      }
    };
    const testBtn = K.button("Test", { icon: "refresh", title: "logline backup target set --test: every check set makes, the probe written, read back and removed, inside the nightly backup's sandbox too for a directory; nothing is stored" });
    const save = K.button("Save", { kind: "primary", type: "submit", icon: "check" });
    testBtn.addEventListener("click", async () => {
      testBtn.disabled = true;
      hint.replaceChildren();
      await run(out, "backup-target-try", params());
      testBtn.disabled = false;
      fingerprint();
    });
    const form = el("form", { class: "kit-form", autocomplete: "off" },
      K.field({ label: "Kind", control: seg }), groups.path, groups.s3, groups.sftp, filesOnly, passNote,
      el("div", { class: "kit-actions" }, testBtn, save, el("span", { class: "kit-hint bk-test-note" }, "Test and Save both check it from the nightly backup's sandbox. ", K.tip(TIP.sandbox, "About the sandbox")),
        el("span", { class: "kit-spacer" }),
        K.button("Keep backups on this host", { kind: "ghost", title: "logline backup target none: the choice is recorded and doctor stops warning", onClick: async () => { const j = await run(out, "backup-target-none", {}); if (j && j.state === "done") v.reload(); } }),
        realTarget(b.target) ? K.button("Forget the target", { kind: "ghost danger", icon: "trash", title: "logline backup target clear: the copies already made stay where they are", onClick: async () => {
          if (!confirm(`Stop copying backups to ${b.location}? The copies already there stay.`)) return;
          const j = await run(out, "backup-target-clear", {});
          if (j && j.state === "done") v.reload();
        } }) : null),
      out, hint);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      save.disabled = true;
      hint.replaceChildren();
      const j = await run(out, "backup-target-set", params());
      save.disabled = false;
      if (!j) return;
      if (j.state === "done") {
        f.secret_key.value = f.password.value = f.private_key.value = "";
        return v.reload();
      }
      fingerprint();
    });
    const now = realTarget(b.target) ? K.kvGrid([["Now", mono(b.location)], ["Kind", KINDS[b.target]],
      ["Last check", b.check ? `${b.check.ok ? "Passed" : "Failed"} ${ago(b.check.time)}${b.check.sandboxed ? ", in the sandbox" : ""}` : "Not yet"],
      ["Copies", b.encrypted ? "Sealed with the passphrase" : "Not encrypted"]]) : null;
    return K.section({ id: "bk-target", title: "Where backups go", icon: "cloud", status: targetState(b),
      intro: "Every backup is copied here, off this host, so a lost disk does not take the backups with it. A secret key, password or private key is stored encrypted and never shown again.",
      children: [now, now ? el("div", { class: "kit-sub" }, "Change it") : null, form] });
  }

  // ---- schedule and keeping -----------------------------------------------------------------------
  function scheduleSection(v) {
    const b = v.b, at = (b.schedule && b.schedule.at) || "02:30";
    const time = K.input({ type: "time", step: "60", value: at, required: "" });
    const keep = K.numberUnit({ value: b.keep || 7, min: 1, max: 365, step: 1, unit: "backups" });
    const out = el("div");
    const save = K.button("Save", { kind: "primary", type: "submit", icon: "check" });
    const form = el("form", { class: "kit-form" },
      el("div", { class: "kit-grid" },
        K.field({ label: "Start at", tip: TIP.at, hint: "Host time, plus up to 30 random minutes.", control: time }),
        K.field({ label: "Keep", tip: TIP.keep, hint: realTarget(b.target) ? "At the target; this host keeps the current chain." : "On this host.", control: keep })),
      el("div", { class: "kit-actions" }, save), out);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      save.disabled = true;
      let ok = true;
      if (time.value && time.value !== at) {
        const j = await run(out, "backup-schedule", { at: time.value });
        ok = !!j && j.state === "done";
      }
      if (ok && Number(keep.control.value) !== Number(b.keep || 0)) {
        const k = el("div");
        out.append(k);
        const j = await run(k, "backup-keep", { keep: keep.control.value });
        ok = !!j && j.state === "done";
      }
      save.disabled = false;
      if (ok) v.reload();
    });
    const sch = b.schedule;
    return K.section({ id: "bk-schedule", title: "Schedule and keeping", icon: "calendar",
      status: sch ? { state: "ok", text: `Nightly at ${sch.at}` } : { state: "off", text: "Not scheduled" },
      intro: "When the nightly backup starts, and how many it keeps before the oldest goes.",
      children: [sch ? K.kvGrid([["Next", `${untilText(sch.next_from)} (${fmtDate(sch.next_from)})`], ["Window, your time", `${hhmm(sch.next_from)} to ${hhmm(sch.next_to)}`], ["Keeps", b.keep ? `${b.keep} nightly backups` : "Not set"]]) : null, form] });
  }

  // ---- restore ------------------------------------------------------------------------------------
  function restoreSection(v) {
    const b = v.b, n = (b.backups || []).length;
    const ways = K.kvGrid([
      ["From this page", "Brings back the events and the engine's data. This host's system settings (/etc/logline, the TLS and master keys, the units) stay as they are."],
      ["From the host's shell", el("span", null, el("code", { text: "sudo logline restore" }), " also puts /etc/logline back, after asking.")],
    ]);
    return K.section({ id: "bk-restore", title: "Restore", icon: "restore", status: { state: n ? "info" : "off", text: n ? `${n} on this host` : "None here" },
      intro: "Check a backup, or bring one back. Every restore starts with a dry run that reads the whole backup and changes nothing.",
      children: [ways, el("div", { class: "kit-sub" }, K.icon("disk"), "On this host"), localList(v),
        el("div", { class: "kit-sub" }, K.icon("cloud"), "At the target"), remoteList(v), v.restore] });
  }

  const verifiedCell = (rec, fallback) => {
    if (!rec) return el("span", { class: "kit-muted", text: fallback });
    return rec.ok ? el("span", { class: "bk-ver", title: fmtDate(rec.time) }, K.chip("ok", "Verified"), " " + ago(rec.time))
      : el("span", { class: "bk-ver", title: rec.error || "" }, K.chip("error", "Failed"), " " + ago(rec.time));
  };
  const table = (head, rows) => el("div", { class: "sv-tablewrap bk-tablewrap" }, el("table", { class: "sv-table bk-table" },
    el("thead", null, el("tr", null, ...head.map((h) => el("th", { class: h === "Size" || h === "Archive" ? "num" : null, text: h })))), el("tbody", null, ...rows)));

  function localList(v) {
    const b = v.b, list = b.backups || [], ver = (b.verified && b.verified.host) || {};
    if (!list.length) return K.emptyState({ art: "backup", title: "No backups on this host yet",
      text: b.indexed ? "The nightly backup makes the first one, or take one now." : "Not known yet: the next backup, or a change to the target, writes the list this page reads.",
      action: { label: "Back up now", icon: "play", onClick: () => backupNow(v) } });
    const withTarget = realTarget(b.target);
    const head = ["Backup", "Taken", "Kind", "Size"].concat(withTarget ? ["At the target"] : [], ["Verified", ""]);
    const rows = list.map((e) => el("tr", null,
      el("td", null, el("code", { text: e.name })),
      el("td", { title: ago(e.time) }, fmtDate(e.time)),
      el("td", { title: e.chain && e.chain.length ? `rests on ${e.chain.join(", ")}` : "" }, !e.clickhouse ? "Files only" : e.base ? `Changes since ${e.base.replace(/^logline-/, "")}` : "Complete"),
      el("td", { class: "num", text: fmtBytes(e.size) }),
      withTarget ? el("td", null, e.copied ? (e.encrypted ? K.chip("ok", "Sealed") : K.chip("warn", "Plain")) : K.chip("off", "Not copied")) : null,
      el("td", null, verifiedCell(ver[e.name], "When made")),
      el("td", { class: "bk-row-actions" },
        K.button("Verify", { size: "sm", title: TIP.verify, onClick: () => verify(v, e.name, false) }),
        K.button("Restore...", { size: "sm", icon: "restore", onClick: () => restoreFor(v, e.name, false) }))));
    return table(head, rows);
  }

  function remoteList(v) {
    const b = v.b;
    if (!realTarget(b.target)) return el("p", { class: "kit-muted", text: "No target is set: nothing is copied off this host." });
    const out = el("div"), ver = (b.verified && b.verified.target) || {};
    const known = {};
    for (const e of b.backups || []) if (e.copied) known[e.name] = e;
    const btn = K.button("List the backups at the target", { icon: "cloud" });
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const j = await run(out, "backup-list-remote", {});
      btn.disabled = false;
      if (!j || j.state !== "done" || !j.stdout) return;
      let got = [];
      try { got = JSON.parse(j.stdout) || []; } catch (err) { return; }
      if (!got.length) return out.replaceChildren(K.emptyState({ art: "target", title: "Nothing there yet", text: `No backups at ${b.location} yet.` }));
      const vbox = el("div");
      out.replaceChildren(table(["Backup", "Taken", "Archive", "Events part", "Sealed", "Verified", ""], got.map((x) => {
        const cell = el("td");
        cell.replaceChildren(verifiedCell(ver[x.name], "Not yet"));
        return el("tr", null, el("td", null, el("code", { text: x.name })), el("td", { text: fmtDate(x.time) }), el("td", { class: "num", text: fmtBytes(x.size) }),
          el("td", { text: x.clickhouse ? `${fmtNum(x.part_files)} objects, ${fmtBytes(x.part_bytes)}` : "Files only" }),
          el("td", null, known[x.name] ? (known[x.name].encrypted ? K.chip("ok", "Yes") : K.chip("warn", "No")) : K.chip("off", "Unknown")),
          cell,
          el("td", { class: "bk-row-actions" },
            K.button("Verify", { size: "sm", title: "logline backup verify --remote: every object read back from the target and checked against the manifest, written nowhere", onClick: async () => {
              const r = await verify(v, x.name, true, vbox);
              if (r) cell.replaceChildren(verifiedCell({ ok: r.state === "done", time: new Date().toISOString(), error: r.error }, ""));
            } }),
            K.button("Restore...", { size: "sm", icon: "restore", onClick: () => restoreFor(v, x.name, true) })));
      })), vbox);
    });
    return el("div", null, el("p", { class: "kit-hint bk-para", text: `What ${b.location} holds, listed with the target's credentials (they never reach this page). Verify reads a copy back from there in full, opening it with the passphrase, and writes nothing.` }),
      el("div", { class: "kit-actions" }, btn), out);
  }

  function restoreFor(v, name, remote) {
    const filesOnly = K.checkRow({ label: "Files only", desc: "Leave the events table as it is.", tip: "Brings back the settings and the engine's data, and keeps the events this host has now.", name: "files_only" });
    const cmds = el("div");
    const draw = () => {
      const flags = (remote ? " --from-remote" : "") + (filesOnly.control.checked ? " --no-clickhouse" : "");
      cmds.replaceChildren(
        el("p", { class: "kit-hint bk-para", text: "On the host, as root: the dry run, then the full restore, /etc/logline included, which asks before it changes anything." }),
        copyBlock(`sudo logline restore --dry-run${flags} ${sh(name)}`),
        copyBlock(`sudo logline restore${flags} ${sh(name)}`),
        remote ? el("p", { class: "kit-hint bk-para", text: "On a new host whose copies are encrypted, add --passphrase-file FILE with the passphrase kept apart from the old host." }) : "");
    };
    filesOnly.control.addEventListener("change", draw);
    draw();
    const out = el("div"), after = el("div");
    const go = K.button("Dry run from here", { kind: "primary", icon: "play", title: TIP.dryRun });
    go.addEventListener("click", async () => {
      go.disabled = true;
      after.replaceChildren();
      const params = { name, from_remote: remote ? "true" : "", files_only: on(filesOnly) };
      const j = await run(out, "restore-check", params);
      go.disabled = false;
      if (!j || j.state !== "done") return;
      const confirmIn = K.input({ placeholder: name });
      const doIt = K.button("Restore", { kind: "primary danger", icon: "restore" });
      const restoreOut = el("div");
      doIt.addEventListener("click", async () => {
        doIt.disabled = true;
        await run(restoreOut, "restore", Object.assign({ confirm: confirmIn.value }, params));
        doIt.disabled = false;
      });
      // The command that brings the system configuration back afterwards
      // (install.SystemConfigCommand): the events are left as the restore
      // from here made them.
      const sysCmd = `sudo logline restore${remote ? " --from-remote" : ""} --no-clickhouse ${sh(name)}`;
      after.replaceChildren(el("div", { class: "bk-danger" },
        K.callout({ state: "ok", title: "The dry run passed.", text: `The restore from here replaces ${filesOnly.control.checked ? "" : "the events table and "}/var/lib/logline/engine with ${name}, and keeps this host's system settings (/etc/logline and the units). The engine and Vector stop while it runs, so this page loses the engine for a while and picks the step up again; a copy of the current files is kept first.` }),
        el("p", { class: "kit-hint bk-para", text: "To bring the backup's system settings back as well, run this on the host as root afterwards, once you have checked the backup is one you trust:" }),
        copyBlock(sysCmd),
        K.field({ label: "Type the backup's name to go ahead", control: confirmIn }), el("div", { class: "kit-actions" }, doIt), restoreOut));
    });
    v.restore.replaceChildren(el("div", { class: "bk-restore-panel kit-rise" },
      el("h4", { class: "bk-restore-title" }, K.icon("restore"), el("span", null, "Restore ", el("code", { text: name }), remote ? " from the target" : " from this host")),
      filesOnly, cmds, el("div", { class: "kit-actions" }, go), out, after));
    v.restore.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  // ---- seal and passphrase ---------------------------------------------------------------------------
  // Generate one, or set one from a file the browser reads; it is never
  // shown back.
  function passSection(v) {
    const b = v.b, out = el("div");
    const replace = K.checkRow({ label: "Replace the passphrase", desc: "The copies made with the old one open only with the old one.", tip: TIP.replace, name: "replace" });
    const pick = K.input({ type: "file", accept: "text/plain,.txt,.key" });
    let fromFile = "";
    pick.addEventListener("change", () => {
      const file = pick.files && pick.files[0];
      if (!file) return;
      const rd = new FileReader();
      rd.onload = () => { fromFile = String(rd.result || ""); };
      rd.readAsText(file);
    });
    const done = (j) => { if (j && j.state === "done") v.reload(); };
    const state = b.encrypted ? { state: "ok", text: "Passphrase set" } : realTarget(b.target) ? { state: "warn", text: "Not set" } : { state: "off", text: "Not set" };
    const lead = b.encrypted
      ? K.callout({ state: "ok", title: "Copies are sealed.", text: "Every copy to the target is encrypted with the passphrase. A lost passphrase is a lost backup: keep a copy apart from this host (sudo cat /etc/logline/backup-passphrase shows it)." })
      : K.callout({ state: realTarget(b.target) ? "warn" : "info", title: "No passphrase yet.", text: "Copies at the target are not encrypted, and a bucket or another host cannot be saved as the target until one is set. Generate one, or set your own from a file; then keep a copy of it apart from this host." });
    const gen = K.button(b.encrypted ? "Generate a new passphrase" : "Generate a passphrase", { kind: b.encrypted ? "" : "primary", icon: "key", onClick: async () => {
      if (b.encrypted && !replace.control.checked) { out.replaceChildren(K.callout({ state: "error", title: "Tick Replace first:", text: "a passphrase is set already." })); return; }
      done(await run(out, "backup-passphrase-generate", { replace: on(replace) }));
    } });
    const fromBtn = K.button("Set from the file", { icon: "file", onClick: async () => {
      if (!fromFile.trim()) { out.replaceChildren(K.callout({ state: "error", title: "Choose the file first:", text: "the one that holds the passphrase." })); return; }
      const j = await run(out, "backup-passphrase-set", { passphrase: fromFile, replace: on(replace) });
      fromFile = ""; pick.value = "";
      done(j);
    } });
    return K.section({ id: "bk-pass", title: "Seal and passphrase", icon: "lock", status: state,
      intro: el("span", null, "The passphrase seals each copy before it leaves this host. ", K.tip(TIP.seal, "About sealing")),
      children: [lead, b.encrypted ? el("div", { class: "kit-checks bk-opts" }, replace) : null,
        el("div", { class: "kit-grid two bk-pass-grid" },
          el("div", { class: "bk-pass-way" }, el("div", { class: "kit-label" }, "Let Logline make one"), el("p", { class: "kit-hint", text: "A long random passphrase, written on this host for root only." }), el("div", null, gen)),
          el("div", { class: "bk-pass-way" }, K.field({ label: "Or use your own, from a file", tip: TIP.passphrase, hint: "A text file with the passphrase on its first line.", control: pick }), el("div", null, fromBtn))),
        realTarget(b.target) && b.encrypted ? el("div", { class: "kit-actions" }, K.button("Seal the newest backup at the target", { icon: "lock", title: TIP.seal, onClick: () => seal(v) })) : null,
        out] });
  }

  // ---- history -----------------------------------------------------------------------------------------
  // The backups this host has and the last failure, as a strip of the
  // last two weeks and a list; then the steps run from this page.
  function historySection(v) {
    const b = v.b, st = b.status || {}, list = b.backups || [], withTarget = realTarget(b.target);
    const items = list.map((e) => ({ time: e.time, state: "ok", stateText: "Worked", title: el("code", { text: e.name }),
      detail: `${contents(e).replace(/^./, (c) => c.toUpperCase())}, ${fmtBytes(e.size)}${withTarget ? (e.copied ? (e.encrypted ? ", copied and sealed" : ", copied") : ", not copied") : ""}.` }));
    const lastFail = when(st.last_failure), lastOK = when(st.last_ok);
    if (lastFail) {
      const copyOnly = lastOK && +new Date(lastFail) === +new Date(lastOK);
      items.push({ time: lastFail, state: copyOnly ? "warn" : "error", stateText: copyOnly ? "Not copied" : "Failed",
        title: copyOnly ? "The copy to the target failed" : "The backup failed", detail: st.last_failure_error || "" });
    }
    const fails = items.filter((x) => x.state === "error").length;
    const recentBox = el("div");
    recent(recentBox, OPS);
    return K.section({ id: "bk-history", title: "History", icon: "history",
      status: !items.length ? { state: "off", text: "Nothing yet" } : fails ? { state: "error", text: `${fails} failed` } : { state: "ok", text: "All worked" },
      intro: "The backups on this host and the last one that failed. Older backups are gone once the nightly run no longer keeps them.",
      children: [K.timeline({ items, days: 14, limit: 6, legend: { ok: "Backed up", warn: "Not copied", error: "Failed", none: "No record" },
        empty: K.emptyState({ art: "history", title: "No backups yet", text: "Each backup shows here as it is made." }) }),
      el("div", { class: "kit-sub" }, K.icon("terminal"), "Recent steps"), recentBox] });
  }

  window.LoglineBackups = { page };
})();
