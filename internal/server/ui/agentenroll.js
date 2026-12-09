/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Adding a collector (docs/AGENT.md, "Enrollment keys", "Installing a
   collector", "Downloading a collector"): a guided flow that picks the machine's
   system, makes an enrollment key with its one-line install, and watches
   the fleet until the new agent shows up; a package to download for a
   platform; and the enrollment keys. Loaded after agents.js, which routes
   #agents/enroll here and hands over its helpers. */
(function () {
  "use strict";
  const L = window.Logline;
  const K = L;
  const { el, api, fmtNum, ago, failed, fmtBytes } = L;
  const can = (c) => L.can(c);
  let H = null; // agents.js's helpers

  const PLATFORMS = { "linux/amd64": "Linux, x86-64", "linux/arm64": "Linux, ARM64", "windows/amd64": "Windows, x86-64", "darwin/amd64": "macOS, Intel", "darwin/arm64": "macOS, Apple silicon" };
  const ARCH = { amd64: "x86-64", arm64: "ARM64" };
  const SYSTEMS = [["linux", "Linux", "Ubuntu, Debian, RHEL and the like"], ["windows", "Windows", "Windows Server and desktop"], ["darwin", "macOS", "Intel and Apple silicon"]];
  const TIP = {
    keyName: "A name to tell this key apart in the list below. The key itself is a secret, shown once.",
    tags: "Tags every collector that joins with this key takes; a group can pick collectors by tag.",
    days: "After this many days the key stops working. Collectors that joined with it keep running.",
    uses: "How many machines may join with it; 0 for any number (one line for a whole fleet).",
    servers: "The addresses the collectors send to, tried in order. The first is the one this page was opened at, or the public URL when one is set.",
  };

  function route(box, helpers) {
    H = helpers;
    return enrollPage(box);
  }

  async function enrollPage(box, done) {
    const r = await H.loadOverview();
    if (!r.ok) return failed(box, r.body.error);
    const ov = H.overview();
    const writable = can("agents.write");
    const msg = el("div");
    const say = (text, state) => { msg.replaceChildren(H.note(text, state === "error" ? "error" : state === "busy" ? "info" : "ok")); msg.scrollIntoView({ block: "nearest" }); };
    const reload = (n) => enrollPage(box, n);
    const keys = ov.keys || [];
    const valid = keys.filter((k) => k.state === "valid").length;
    const keysBox = el("div", null, keysView(writable, ov, say, reload));
    // After the guide makes a key, the list shows it.
    const refreshKeys = async () => { const x = await H.loadOverview(); if (x.ok) keysBox.replaceChildren(keysView(writable, H.overview(), say, reload)); };
    box.replaceChildren(
      typeof done === "string" ? H.note(done) : "", msg,
      H.sec({ id: "ag-add", title: "Add a collector", icon: "plus", status: ov.ready ? { state: "ok", text: "Ready" } : { state: "warn", text: "Not set up" },
        intro: "Three steps: pick the machine's system, run one line on it, and watch it join. It takes about a minute.",
        children: [guide(writable, ov, reload, refreshKeys)] }),
      H.sec({ id: "ag-download", title: "Or download a package", icon: "archive", collapsible: true, open: false,
        intro: "For a machine that cannot reach this engine to download, or to hand to configuration management: the collector, its settings and a new key in one file.",
        children: [downloadView(writable, ov, say, reload)] }),
      H.sec({ id: "ag-keys", title: "Enrollment keys", icon: "key", status: { state: valid ? "ok" : "off", text: `${fmtNum(valid)} valid` },
        intro: el("span", null, "A new collector joins with a key; it then has its own identity and never needs the key again. Revoke a key once its machines are in. ",
          K.tip("The list shows each key's uses and state, never its value: a key is shown once, when it is made.", "About keys")),
        children: [keysBox] }));
  }

  // ---- the guided flow ----------------------------------------------------------------

  // guide is the three steps: the system, the line to run, the agent
  // joining. Each step opens once the one before is done.
  function guide(writable, ov, reload, refreshKeys) {
    const builds = ov.builds || [];
    const archs = (os) => builds.filter((b) => b.os === os).map((b) => ARCH[b.arch] || b.arch);
    const pre = [];
    if (!writable) pre.push(K.callout({ state: "info", title: "You can look, not add.", text: "Adding a collector makes an enrollment key, which needs the agents.write permission." }));
    if (!ov.ready) pre.push(K.callout({ state: "warn", title: "Collectors are not set up on this engine yet.", text: "Collectors can join, but their events wait until the collectors' input is set up.", action: { label: "Set it up", href: "#agents/settings" } }));
    if (!builds.length) pre.push(K.callout({ state: "warn", title: "This engine carries no collector builds,", text: "so there is no one-line install: the key below goes in a collector's agent.json by hand. A release build carries them; LOGLINE_AGENT_DIR can name a directory of them." }));

    let os = "linux";
    const steps = el("ol", { class: "ag-steps" });
    const step = (n, title, body, state) => el("li", { class: "ag-gstep is-" + state },
      el("div", { class: "ag-gstep-rail", "aria-hidden": "true" }, el("span", { class: "ag-gstep-num" }, state === "done" ? K.icon("check", "sm") : String(n))),
      el("div", { class: "ag-gstep-body" }, el("h4", { class: "ag-gstep-title" }, title, el("span", { class: "kit-sr", text: state === "done" ? " (done)" : state === "todo" ? " (next)" : "" })), body));

    // Step 1: the system.
    const pick = K.segmented({ name: "ag-os", label: "The machine's system", value: os, onChange: (v) => { os = v; if (made) drawLines(); },
      options: SYSTEMS.map(([v, label, hint]) => ({ value: v, label, hint: builds.length ? (archs(v).length ? `${hint}. ${archs(v).join(", ")}.` : "No build on this engine.") : hint })) });
    // The segmented control's icons are the kit's: put the systems' own in.
    pick.querySelectorAll(".kit-seg-face").forEach((f, i) => f.prepend(H.osIcon(SYSTEMS[i][0])));
    pick.classList.add("ag-os-pick");

    // Step 2: the key's options, then the line.
    const today = new Date();
    const stamp = `${today.getFullYear()}${String(today.getMonth() + 1).padStart(2, "0")}${String(today.getDate()).padStart(2, "0")}-${String(today.getHours()).padStart(2, "0")}${String(today.getMinutes()).padStart(2, "0")}${String(today.getSeconds()).padStart(2, "0")}`;
    const name = K.input({ value: "add-" + stamp, pattern: "[a-z0-9][a-z0-9_-]{0,62}", required: "required" });
    const tags = K.input({ placeholder: "prod, web" });
    const days = K.numberUnit({ value: 7, min: 1, max: 366, unit: "days" });
    const uses = K.numberUnit({ value: 0, min: 0, unit: "machines" });
    const opts = el("details", { class: "ag-help ag-opts" }, el("summary", null, H.ico("sliders"), el("span", { text: "Options: name, tags, how long and how many" })),
      el("div", { class: "kit-grid" }, K.field({ label: "Key name", tip: TIP.keyName, control: name }), K.field({ label: "Tags for its collectors", tip: TIP.tags, hint: "Optional; separated by commas.", control: tags }),
        K.field({ label: "Valid for", tip: TIP.days, control: days }), K.field({ label: "Machines it may add", tip: TIP.uses, hint: "0 for any number.", control: uses })));
    const makeOut = el("div");
    const make = H.btn("Make the install line", { kind: "primary", size: "lg", icon: "key", disabled: !writable });
    const lineBox = el("div", { class: "ag-lines" });
    let made = null;
    // The newest agents before the key was made: any other that shows up
    // is a new one (the engine's clock and this browser's need not agree).
    let before = null;
    const s2body = el("div", null,
      el("p", { class: "kit-hint ag-para", text: "This makes an enrollment key and the one line that installs the collector with it. The line holds the key: keep it to people who may add machines." }),
      opts, el("div", { class: "kit-actions" }, make), makeOut, lineBox);

    // Step 3: the new agent joining.
    const watch = el("div", { class: "ag-watch" });

    const draw = () => {
      const st = made ? ["done", "now", "now"] : ["now", "now", "todo"];
      steps.replaceChildren(
        step(1, "Pick the machine's system", el("div", null, el("p", { class: "kit-hint ag-para", text: "The machine whose logs you want here: the collector is installed there, not on this engine." }), pick), st[0]),
        step(2, made ? "Run this line on the machine" : "Get the install line", s2body, st[1]),
        step(3, "Watch it join", made ? watch : el("p", { class: "kit-hint", text: "Once the line runs, the new collector shows up here by itself, usually within a minute." }), st[2]));
    };

    function drawLines() {
      const b = made;
      const parts = [];
      const lineFor = (o) => o === "windows" ? b.install_windows : b.install;
      const where = { linux: "In a terminal on the Linux machine, as a user who may use sudo:", darwin: "In Terminal on the Mac, as a user who may use sudo:", windows: "In PowerShell on the Windows machine, run as administrator:" };
      const sysName = (SYSTEMS.find((x) => x[0] === os) || [])[1];
      if (lineFor(os)) {
        parts.push(el("p", { class: "ag-where" }, H.osIcon(os), el("span", { text: where[os] })), H.commandBox(lineFor(os), { label: `The install line for ${sysName}` }),
          el("p", { class: "kit-hint ag-para", text: os === "windows" ? "It downloads the collector from this engine, checks it, and installs it as the LoglineAgent service with the key." : "It downloads the collector for the machine's platform from this engine and installs it as a service with the key." }));
      } else {
        parts.push(K.callout({ state: "warn", title: "No one-line install here:", text: "this engine carries no collector builds, or its certificate cannot be pinned. Put the key below in the collector's agent.json as enroll_key." }));
      }
      parts.push(H.kv([["The key, shown once", el("code", { class: "ag-key", text: b.value })], ["Name", b.key.name], ["Valid until", new Date(b.key.expires).toLocaleString()],
        ["Machines", b.key.max_uses ? `up to ${b.key.max_uses}` : "any number"]]));
      // The other systems' lines, and removing it from Windows.
      const others = SYSTEMS.filter(([o]) => o !== os && lineFor(o));
      const more = [];
      for (const [o, label] of others) more.push(el("p", { class: "ag-where" }, H.osIcon(o), el("span", { text: where[o] })), H.commandBox(lineFor(o), { label: `The install line for ${label}` }));
      if (b.uninstall_windows) more.push(el("p", { class: "ag-where" }, H.osIcon("windows"), el("span", { text: "To remove it from a Windows machine later (the service, its program and its state), in PowerShell run as administrator:" })), H.commandBox(b.uninstall_windows, { label: "The uninstall line for Windows" }));
      if (more.length) parts.push(el("details", { class: "ag-help" }, el("summary", null, H.ico("agent"), el("span", { text: "The lines for the other systems" })), ...more));
      if (b.install_proxy || b.install_windows_proxy) parts.push(proxyLines(b));
      if (b.install || b.install_windows) parts.push(el("p", { class: "kit-hint ag-para", text: "Downloading with the key does not use it up; joining does." }));
      lineBox.replaceChildren(...parts);
    }

    make.addEventListener("click", async () => {
      make.disabled = true;
      makeOut.replaceChildren();
      const was = await api("/api/agent-fleet?sort=enrolled&dir=desc&limit=50");
      before = new Set(was.ok ? (was.body.agents || []).map((a) => a.id) : []);
      const r = await api("/api/agent-keys", { method: "POST", body: { name: name.value.trim(), tags: H.lines(tags.value), days: H.numOr0(days.control.value), max_uses: H.numOr0(uses.control.value) } });
      make.disabled = false;
      if (!r.ok) { makeOut.replaceChildren(H.note(r.body.error, "error")); return; }
      made = r.body;
      make.hidden = true;
      opts.hidden = true;
      s2body.firstChild.hidden = true;
      drawLines();
      draw();
      watchFleet();
      refreshKeys();
    });

    // watchFleet looks at the newest agents every few seconds and shows
    // the ones that joined since the key was made.
    const seen = new Map();
    async function watchFleet() {
      const radar = el("div", { class: "ag-radar", role: "status" },
        el("span", { class: "ag-radar-dot", "aria-hidden": "true" }, el("i"), el("i"), H.ico("pulse")),
        el("div", null, el("strong", { text: "Waiting for the new collector..." }), el("p", { class: "kit-hint", text: "Run the line on the machine. This checks every few seconds; you can leave the page, and the collector joins all the same." })));
      const found = el("div", { class: "ag-found" });
      watch.replaceChildren(radar, found);
      const started = Date.now();
      async function tick() {
        if (!document.body.contains(watch)) return;
        const r = await api("/api/agent-fleet?sort=enrolled&dir=desc&limit=20");
        if (r.ok) {
          for (const a of r.body.agents || []) {
            if (!before.has(a.id)) seen.set(a.id, a);
          }
          drawFound(found, radar);
        }
        if (Date.now() - started < 30 * 60 * 1000) H.later(tick, 4000);
        else radar.replaceChildren(el("p", { class: "kit-hint", text: "Stopped watching after 30 minutes. New collectors show in the fleet whenever they join." }));
      }
      tick();
    }
    function drawFound(found, radar) {
      const list = [...seen.values()];
      if (!list.length) return;
      radar.classList.add("is-found");
      const strong = radar.querySelector("strong");
      if (strong) strong.textContent = list.length === 1 ? "It joined." : `${list.length} collectors joined.`;
      const p = radar.querySelector("p");
      if (p) p.textContent = "Run the same line on more machines to add them too: each shows up here as it joins.";
      found.replaceChildren(...list.map((a) => {
        const live = a.status !== "new";
        const noGroup = !(a.groups || []).length;
        return el("div", { class: "ag-joined kit-rise" },
          el("span", { class: "ag-joined-icon" }, H.osIcon(a.os)),
          el("div", { class: "ag-joined-text" },
            el("div", { class: "ag-joined-title" }, el("a", { href: "#agents/agent/" + H.enc(a.id), text: a.name }), H.statusChip(a.status)),
            el("p", { class: "kit-hint", text: `${a.host || a.name}, ${H.OS_NAMES[a.os] || a.os || ""} ${a.arch || ""}, collector ${a.version || "?"}. ${live ? "Checked in " + ago(a.last_seen) + "." : "Joined; waiting for its first check-in."}` }),
            noGroup ? K.callout({ state: "warn", title: "It reads nothing yet:", text: "no group picks it. Make a group whose rules match it, then deploy a configuration to the group.", action: { label: "Groups", href: "#agents/groups" } })
              : el("p", { class: "kit-hint" }, "In ", ...a.groups.flatMap((g, i) => [i ? ", " : "", el("strong", { text: g })]), ": it reads what they give it.")),
          H.btn("Open", { size: "sm", href: "#agents/agent/" + H.enc(a.id), icon: "next" }));
      }));
    }

    draw();
    return el("div", null, ...pre, steps);
  }

  // proxyLines is the one-line installs through a proxy: the URL typed
  // here goes into the lines in this browser only (it may hold the
  // proxy's password), quoted for each shell.
  function proxyLines(b) {
    const url = K.input({ placeholder: "http://proxy.example:8080", "aria-label": "The proxy's URL" });
    const out = el("div");
    const sh = (v) => "'" + v.replace(/'/g, "'\\''") + "'";
    const ps = (v) => "'" + v.replace(/'/g, "''") + "'";
    const draw = () => {
      const v = url.value.trim();
      if (!v) { out.replaceChildren(); return; }
      let u = null;
      try { u = new URL(v); } catch (err) { /* not a URL: said below */ }
      if (!u || !["http:", "https:", "socks5:"].includes(u.protocol) || !u.hostname || !u.port || (u.pathname !== "/" && u.pathname !== "") || u.search || /[\s]/.test(v)) {
        out.replaceChildren(H.note("A proxy's URL is http://, https:// or socks5:// host:port, with nothing after the port.", "error"));
        return;
      }
      const parts = [];
      if (b.install_proxy) parts.push(el("p", { class: "ag-where" }, H.osIcon("linux"), el("span", { text: "Linux or macOS, through the proxy (curl downloads through it, and the collector's agent.json gets it):" })), H.commandBox(b.install_proxy.split(b.proxy_placeholder).join(sh(v))));
      if (b.install_windows_proxy && u.protocol === "http:") parts.push(el("p", { class: "ag-where" }, H.osIcon("windows"), el("span", { text: "Windows, through the proxy (the download and the collector's agent.json):" })), H.commandBox(b.install_windows_proxy.split(b.proxy_placeholder).join(ps(v))));
      else if (b.install_windows_proxy) parts.push(el("p", { class: "kit-hint", text: "The Windows line goes through http:// proxies only; install with this proxy by hand (install.cmd --proxy URL)." }));
      if (u.username) parts.push(K.callout({ state: "info", text: "These lines hold the proxy's password: it stays in this browser, and on the host it is in agent.json, readable by the collector and administrators only." }));
      out.replaceChildren(...parts);
    };
    url.addEventListener("input", draw);
    return el("details", { class: "ag-help" }, el("summary", null, H.ico("cloud"), el("span", { text: "The machine reaches this engine through a proxy" })),
      el("p", { class: "kit-hint ag-para", text: "Give the proxy's URL: the lines below download through it and write it into the collector's agent.json (sudo drops your shell's proxy variables, so the line says it). The engine's certificate stays pinned through the proxy." }),
      K.field({ label: "The proxy's URL", control: url }), out);
  }

  // ---- a package to download ------------------------------------------------------------

  // downloadView makes a package for a platform (POST /api/agent-downloads).
  function downloadView(writable, ov, say, reload) {
    const builds = ov.builds || [];
    if (!builds.length) return K.emptyState({ art: "empty", title: "No collector builds here", text: el("span", null, "A release build carries them; LOGLINE_AGENT_DIR can name a directory of them (", L.docLink("AGENT.md"), ", \"Downloading a collector\").") });
    const list = builds.map((b) => `${PLATFORMS[b.os + "/" + b.arch] || b.os + "/" + b.arch} (${fmtBytes(b.size)})`).join(", ");
    if (!writable) return K.callout({ state: "info", text: `Collector ${builds[0].version} for ${list}. Downloading one makes an enrollment key, which needs agents.write.` });
    const d = ov.download || {};
    const platform = K.select({ options: builds.map((b) => [b.os + "/" + b.arch, `${PLATFORMS[b.os + "/" + b.arch] || b.os + "/" + b.arch}, ${fmtBytes(b.size)}`]) });
    const servers = el("textarea", { rows: "2" });
    servers.value = (d.servers || []).join("\n");
    const tags = K.input({ placeholder: "prod, web" });
    const days = K.numberUnit({ value: 7, min: 1, max: 366, unit: "days" });
    const uses = K.numberUnit({ value: 0, min: 0, unit: "machines" });
    const go = H.btn("Download", { kind: "primary", type: "submit", icon: "upload" });
    go.replaceChildren(H.ico("download"), el("span", { text: "Download" }));
    const trust = d.pinned ? "The collectors trust only this engine's own CA." : d.ca ? "This engine's certificate is not signed by its own CA, so the collectors trust the system's roots as well as its CA." : "This engine has no CA of its own; the collectors trust the system's roots.";
    const form = el("form", { class: "kit-form", autocomplete: "off" },
      el("p", { class: "kit-hint ag-para", text: `The collector ${builds[0].version}, with agent.json and an install script. It carries a new enrollment key: keep it to people who may add machines, and revoke the key below when the machines are in. ${trust}` }),
      ov.ready ? null : K.callout({ state: "warn", text: "Collectors are not set up yet (Settings): collectors from this download enroll, and their events wait until they are." }),
      el("div", { class: "kit-grid" }, K.field({ label: "Platform", control: platform }), K.field({ label: "Tags for its collectors", tip: TIP.tags, hint: "Optional.", control: tags }),
        K.field({ label: "Key valid for", tip: TIP.days, control: days }), K.field({ label: "Machines it may add", tip: TIP.uses, hint: "0 for any number.", control: uses })),
      K.field({ label: "Engine addresses the collectors use", tip: TIP.servers, hint: "One a line, https://host[:port].", control: servers, wide: true }),
      el("div", { class: "kit-actions" }, go));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const [os, arch] = platform.value.split("/");
      go.disabled = true;
      say("Making the package...", "busy");
      try {
        const res = await fetch("/api/agent-downloads", { method: "POST", headers: { "Content-Type": "application/json", "X-Logline-Client": "web" },
          body: JSON.stringify({ os, arch, servers: servers.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean), tags: H.lines(tags.value), days: H.numOr0(days.control.value), max_uses: H.numOr0(uses.control.value) }) });
        if (!res.ok) {
          let why = res.statusText;
          try { why = (await res.json()).error || why; } catch (err) { /* not JSON: the status says it */ }
          say(why, "error");
          return;
        }
        const blob = await res.blob();
        const name = ((res.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/) || [])[1] || "logline-agent";
        const key = res.headers.get("X-Logline-Agent-Key") || "";
        const url = URL.createObjectURL(blob);
        const a = el("a", { href: url, download: name });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 60000);
        const how = os === "windows" ? "unzip it on the host and run install.cmd as an administrator" : "unpack it on the host (tar xzf) and run sudo ./install.sh in its folder";
        reload(`Downloaded ${name}, with the enrollment key ${key}: ${how}. The collectors appear in the fleet as they enroll.`);
      } catch (err) {
        say("The download failed: " + err.message, "error");
      } finally {
        go.disabled = false;
      }
    });
    return form;
  }

  // ---- the keys ---------------------------------------------------------------------------

  const KEY_STATE = { valid: "ok", revoked: "error", expired: "warn", "used up": "off" };
  // until is how long a key has left, or how long ago it ran out.
  const until = (iso) => {
    const ms = new Date(iso) - Date.now();
    if (ms <= 0) return "Ended " + ago(iso);
    const d = ms >= 86400000 ? Math.round(ms / 86400000) : 0, h = Math.max(1, Math.round(ms / 3600000));
    return d ? `In ${d} day${d === 1 ? "" : "s"}` : `In ${h} h`;
  };
  function keysView(writable, ov, say, reload) {
    const keys = ov.keys || [];
    if (!keys.length) return K.emptyState({ art: "seal", title: "No keys yet", text: "Adding a collector, or downloading a package, makes one.", action: writable ? { label: "Add a collector", onClick: () => H.jump("ag-add") } : null });
    const head = ["Name", "Key", "Tags", "Used", "Expires", "State"].concat(writable ? [""] : []);
    const rows = keys.map((k) => {
      const st = k.state;
      const used = k.max_uses ? K.meter({ used: k.uses, total: k.max_uses, warn: 0.8, crit: 1, text: `${k.uses} of ${k.max_uses}, ${st !== "valid" ? 0 : k.uses_left} left` })
        : el("span", { text: `${k.uses}, ${st !== "valid" ? "none" : "any number"} left` });
      const acts = [];
      if (writable) {
        if (!k.revoked) acts.push(H.btn("Revoke", { size: "sm", icon: "off", onClick: async () => {
          if (!confirm(`Revoke ${k.name}? No more collectors enroll with it; the ones it enrolled keep running.`)) return;
          const r = await api(`/api/agent-keys/${H.enc(k.name)}/revoke`, { method: "POST" });
          if (!r.ok) { say(r.body.error, "error"); return; }
          reload(`Revoked ${k.name}.`);
        } }));
        acts.push(H.btn("Delete", { size: "sm", kind: "ghost danger", icon: "trash", onClick: async () => {
          const r = await api("/api/agent-keys/" + H.enc(k.name), { method: "DELETE" });
          if (!r.ok) { say(r.body.error, "error"); return; }
          reload(`Deleted ${k.name}.`);
        } }));
      }
      return el("tr", null,
        el("td", null, el("strong", { text: k.name })),
        el("td", null, el("code", { text: k.prefix + "..." })),
        el("td", null, (k.tags || []).length ? el("span", { class: "ag-tags" }, ...k.tags.map((t) => el("span", { class: "ag-tag", text: t }))) : el("span", { class: "kit-muted", text: "none" })),
        el("td", { class: "ag-key-used" }, used),
        el("td", { title: new Date(k.expires).toLocaleString(), text: until(k.expires) }),
        el("td", null, K.chip(KEY_STATE[st] || "off", H.cap(st))),
        writable ? el("td", { class: "ag-row-actions" }, ...acts) : null);
    });
    return el("div", { class: "sv-tablewrap ag-tablewrap" }, el("table", { class: "sv-table ag-keys" },
      el("thead", null, el("tr", null, ...head.map((h) => el("th", { text: h })))), el("tbody", null, ...rows)));
  }

  window.LoglineAgentEnroll = { route };
})();
