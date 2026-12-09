/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The GeoIP section of Settings, Lookups (docs/LOOKUPS.md, "GeoIP"):
   the database iplocation reads, with its source, date, rows and the
   attribution its license asks for; with lookups.write one drop zone
   or file picker takes DB-IP's IP to City Lite CSV or MaxMind's
   GeoLite2 City CSV zip, sends it with its progress, shows the
   engine's review of it, and loads it on a yes with the load's
   progress. Replace and Remove do what they say. Loaded after app.js,
   whose helpers it takes from window.Logline; app.js calls render()
   with the section's element. */
(function () {
  "use strict";
  const L = () => window.Logline;
  const DBIP_URL = "https://db-ip.com/db/download/ip-to-city-lite";
  const MAXMIND_URL = "https://dev.maxmind.com/geoip/geolite2-free-geolocation-data";
  const PHASES = { reading: "Writing the rows", checking: "Checking the rows ClickHouse holds", preparing: "Loading the dictionaries", swapping: "Switching searches to it" };

  // The section's state: the last answer of GET /api/geoip, what the
  // drop zone is doing, a review waiting for a yes, a message.
  let st = { box: null, data: null, mode: "idle", review: null, replaces: null, msg: null, timer: null, replacing: false };

  function render(box) {
    stop();
    st = { box, data: null, mode: "idle", review: null, replaces: null, msg: null, timer: null, replacing: false };
    refresh();
  }

  function stop() {
    if (st.timer) clearInterval(st.timer);
    st.timer = null;
  }

  async function refresh() {
    const { api } = L();
    const r = await api("/api/geoip");
    if (!st.box || !st.box.isConnected) { stop(); return; }
    if (!r.ok) { L().failed(st.box, r.body.error); return; }
    st.data = r.body;
    const load = r.body.load;
    if (load && load.state === "running") {
      st.mode = "loading";
      if (!st.timer) st.timer = setInterval(refresh, 1000);
    } else if (st.mode === "loading") {
      stop();
      st.mode = "idle";
      st.replacing = false;
      if (load && load.state === "failed") st.msg = { bad: true, text: `The load failed: ${load.error}. Nothing changed; searches read what they read before.` };
      else if (r.body.database) st.msg = { text: `Loaded ${r.body.database.title}${r.body.database.date ? ", dated " + r.body.database.date : ""}. Searches with iplocation read it now.` };
    }
    draw();
    if (location.hash === "#settings/lookups/geoip" && !st.scrolled) {
      st.scrolled = true;
      st.box.scrollIntoView({ block: "start" });
    }
  }

  const writer = () => L().can("lookups.write");
  const plural = (n, w) => `${L().fmtNum(n)} ${w}${n === 1 ? "" : "s"}`;

  function draw() {
    const { el } = L();
    const db = st.data && st.data.database;
    const parts = [el("h3", { text: "GeoIP database" }),
      el("p", null, el("code", { text: "iplocation" }), " adds City, Region, Country, lat and lon to each result from a city database you download yourself, under its license: ",
        el("a", { href: DBIP_URL, target: "_blank", rel: "noopener noreferrer", text: "DB-IP IP to City Lite" }), " (free, CC BY 4.0, the CSV) or ",
        el("a", { href: MAXMIND_URL, target: "_blank", rel: "noopener noreferrer", text: "MaxMind GeoLite2 City" }), " (free with your own MaxMind account, the CSV zip). Logline ships and downloads no GeoIP data.")];
    if (st.msg) parts.push(el("p", { class: st.msg.bad ? "geo-msg bad" : "geo-msg", role: "status", text: st.msg.text }));
    if (st.mode === "loading") parts.push(loadingView());
    else if (st.mode === "review") parts.push(reviewView());
    else {
      parts.push(db ? loadedCard(db) : el("p", { class: "geo-none" }, "No GeoIP database is loaded. A search with ", el("code", { text: "iplocation" }), " fails until one is."));
      if (writer() && (!db || st.replacing || st.mode === "uploading")) parts.push(dropZone(db));
      if (!writer()) parts.push(el("p", { class: "muted", text: "Loading, replacing and removing the database needs the lookups.write capability (power and admin roles)." }));
    }
    st.box.replaceChildren(...parts);
  }

  function attribution(lic) {
    const { el } = L();
    if (!lic.attribution) return el("p", { class: "geo-license muted", text: `License: ${lic.license}.` });
    const text = lic.attribution_url && !lic.attribution.includes(lic.attribution_url)
      ? el("a", { href: lic.attribution_url, target: "_blank", rel: "noopener noreferrer", text: lic.attribution })
      : document.createTextNode(lic.attribution);
    return el("div", { class: "geo-attribution" },
      el("div", { class: "geo-attribution-label", text: "Attribution its license requires wherever its data is shown" }),
      el("div", { class: "geo-attribution-text" }, text),
      el("div", { class: "muted geo-license" }, "License: ", lic.license_url ? el("a", { href: lic.license_url, target: "_blank", rel: "noopener noreferrer", text: lic.license }) : lic.license, "."));
  }

  function facts(rows) {
    const { el } = L();
    return el("dl", { class: "kv geo-facts" }, ...rows.filter(Boolean).flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)]));
  }

  function loadedCard(db) {
    const { el, fmtNum, fmtBytes, fmtDate, api } = L();
    const actions = writer() ? el("div", { class: "geo-actions" },
      el("button", { type: "button", class: "small", text: st.replacing ? "Keep this one" : "Replace", onclick: () => { st.replacing = !st.replacing; st.msg = null; draw(); } }),
      el("button", { type: "button", class: "small danger", text: "Remove", onclick: async () => {
        if (!confirm(`Remove ${db.title}? Searches with iplocation fail until a database is loaded again.`)) return;
        const r = await api("/api/geoip", { method: "DELETE" });
        st.msg = r.ok ? { text: `Removed ${db.title}. Searches with iplocation fail until a database is loaded again.` } : { bad: true, text: r.body.error };
        st.replacing = false;
        refresh();
      } })) : null;
    const q = "index=* | iplocation clientip | stats count by Country";
    return el("div", { class: "geo-card" },
      el("div", { class: "geo-card-title" }, el("span", { class: "badge ok", text: "loaded" }), el("strong", { text: db.title })),
      facts([
        ["Source", db.title],
        ["Date", db.date || "not given in the file"],
        db.file ? ["File", `${db.file} (${fmtBytes(db.bytes)})`] : null,
        ["Networks", `${fmtNum(db.rows)} rows: ${fmtNum(db.ipv4)} IPv4, ${fmtNum(db.ipv6)} IPv6`],
        ["In ClickHouse", `${plural(db.networks || 0, "network")} with the reserved ones, ${plural(db.locations || 0, "place")}`],
        ["Loaded", `${fmtDate(db.loaded_at)}${db.loaded_by ? " by " + db.loaded_by : ""}`],
      ]),
      attribution(db),
      el("p", { class: "muted geo-use" }, "Search with it: ", el("a", { href: "#q=" + encodeURIComponent(q), text: q })),
      actions);
  }

  function dropZone(db) {
    const { el, fmtBytes } = L();
    const status = el("div", { class: "geo-status", role: "status" });
    const pick = el("input", { type: "file", accept: ".csv,.gz,.zip,text/csv,application/gzip,application/zip", class: "geo-file", "aria-label": "Choose the GeoIP database file" });
    pick.addEventListener("change", () => { if (pick.files[0]) send(pick.files[0], status); });
    const drop = el("div", { class: "geo-drop", tabindex: "0", role: "button", "aria-label": "Drop the GeoIP database file here, or press Enter to choose it" },
      el("strong", { text: db ? "Drop the new database file here" : "Drop the database file here" }),
      el("span", { class: "muted", text: `dbip-city-lite-YYYY-MM.csv.gz (or the .csv), or GeoLite2-City-CSV_YYYYMMDD.zip; up to ${fmtBytes(st.data.max_bytes)}. Nothing is loaded before you see what the file holds.` }),
      el("button", { type: "button", class: "small", text: "Choose the file", onclick: (e) => { e.stopPropagation(); pick.click(); } }),
      pick);
    drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick.click(); } });
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (e) => {
      e.preventDefault();
      drop.classList.remove("over");
      const f = e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) send(f, status);
    });
    return el("div", { class: "geo-import" }, drop, status);
  }

  // send uploads the file as the request body with its progress, then
  // waits for the engine to read it whole and answer the review.
  function send(file, status) {
    const { el, fmtBytes } = L();
    st.mode = "uploading";
    st.msg = null;
    const bar = el("progress", { class: "geo-progress", max: "100", value: "0" });
    const text = el("span", { class: "muted", text: `Sending ${file.name}...` });
    status.replaceChildren(bar, text);
    const x = new XMLHttpRequest();
    x.open("POST", "/api/geoip/uploads?name=" + encodeURIComponent(file.name));
    x.setRequestHeader("X-Logline-Client", "web");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      bar.value = Math.floor((e.loaded / e.total) * 100);
      text.textContent = `Sending ${file.name}: ${fmtBytes(e.loaded)} of ${fmtBytes(e.total)}`;
    };
    x.upload.onload = () => {
      bar.removeAttribute("value"); // indeterminate while the engine reads it
      text.textContent = `Reading ${file.name} through to count its networks; a City file takes a minute...`;
    };
    x.onload = () => {
      let body = {};
      try { body = JSON.parse(x.responseText); } catch (e) { body = { error: x.statusText || "the engine's answer did not read" }; }
      if (x.status !== 201) {
        st.mode = "idle";
        status.replaceChildren(el("p", { class: "error", text: body.error || `HTTP ${x.status}` }));
        return;
      }
      st.mode = "review";
      st.review = body.upload;
      st.replaces = body.replaces;
      draw();
    };
    x.onerror = () => {
      st.mode = "idle";
      status.replaceChildren(el("p", { class: "error", text: "The upload stopped: the connection to the engine closed." }));
    };
    x.send(file);
  }

  function reviewView() {
    const { el, fmtNum, fmtBytes, api } = L();
    const rv = st.review;
    const cancel = async () => {
      await api("/api/geoip/uploads/" + encodeURIComponent(rv.id), { method: "DELETE" });
      st.mode = "idle";
      st.review = null;
      draw();
    };
    const go = el("button", { type: "button", class: "primary", text: st.replaces ? "Replace with this database" : "Load this database" });
    go.addEventListener("click", async () => {
      go.disabled = true;
      const r = await api("/api/geoip/uploads/" + encodeURIComponent(rv.id) + "/load", { method: "POST" });
      if (!r.ok) { st.msg = { bad: true, text: r.body.error }; st.mode = "idle"; draw(); return; }
      st.mode = "loading";
      st.review = null;
      st.data.load = r.body.load;
      draw();
      if (!st.timer) st.timer = setInterval(refresh, 1000);
    });
    return el("div", { class: "geo-review" },
      el("h4", { text: "What the file holds" }),
      facts([
        ["Source", rv.title],
        ["Date", rv.date || "not given in the file"],
        ["File", `${rv.file} (${fmtBytes(rv.bytes)})`],
        ["Networks", `${fmtNum(rv.rows)} rows: ${fmtNum(rv.ipv4)} IPv4, ${fmtNum(rv.ipv6)} IPv6`],
        rv.skipped ? ["No location", `${plural(rv.skipped, "row")} the file marks as reserved, left out`] : null,
      ]),
      attribution(rv),
      st.replaces ? el("p", { text: `It replaces ${st.replaces.title}${st.replaces.date ? ", dated " + st.replaces.date : ""}. Searches read the one loaded now until the new one is whole.` }) : null,
      el("div", { class: "geo-actions" }, go, el("button", { type: "button", class: "small", text: "Cancel", onclick: cancel })));
  }

  function loadingView() {
    const { el, fmtNum } = L();
    const l = (st.data && st.data.load) || { phase: "reading", rows: 0, total: 0 };
    const bar = el("progress", { class: "geo-progress", max: "100" });
    let line = PHASES[l.phase] || "Loading";
    if (l.phase === "reading" && l.total) {
      bar.value = Math.min(100, Math.floor((l.rows / l.total) * 100));
      line += `: ${fmtNum(l.rows)} of ${fmtNum(l.total)} rows`;
    } else if (l.phase === "preparing" && l.nodes > 1) {
      bar.value = Math.floor(((l.nodes_done || 0) / l.nodes) * 100);
      line += ` on ${l.nodes_done || 0} of ${l.nodes} nodes`;
    }
    return el("div", { class: "geo-review", role: "status" },
      el("h4", { text: `Loading ${l.title || "the database"}` }), bar,
      el("p", { class: "muted", text: line + (st.data && st.data.database
        ? ". Searches read the database loaded now until this one is whole; you may leave this page."
        : ". Searches with iplocation work once it is whole; you may leave this page.") }));
  }

  window.LoglineGeoIP = { render, stop };
})();
