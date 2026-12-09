/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Logline search jobs (docs/JOBS.md): the caller's jobs, an admin's
   everyone's, with their state and progress; open a finished one's
   results on the search page, share or unshare a done one by link,
   cancel or delete one. Loaded after
   app.js, which hands over its helpers as window.Logline and routes
   #jobs here. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtNum, ago, fmtDate, grid, docLink, failed, fmtBytes, fmtMS } = L;

  const root = () => $("page-jobs");
  const can = (c) => L.can(c);
  let timer = null;
  let filterText = "";

  function route() { renderList(); }
  function teardown() { if (timer) { clearTimeout(timer); timer = null; } }

  const FINISHED = new Set(["done", "failed", "cancelled"]);
  const BADGE = { queued: "quiet", running: "warn", done: "ok", failed: "fail", cancelled: "quiet" };
  const stateBadge = (j) => el("span", { class: "badge " + (BADGE[j.state] || "quiet"), text: j.state });
  // A shared job carries a second badge, with who shared it.
  const sharedBadge = (j) => j.shared ? el("span", { class: "badge shared", text: "shared", title: `Shared by ${j.shared_by} on ${fmtDate(j.shared_at)}; anyone signed in who may search reads it from its link, whatever indexes they may search` }) : null;
  // keptUntil is when a finished job's result goes: its own expiry, or
  // its share's end.
  function keptUntil(j) {
    if (!FINISHED.has(j.state) || !j.expires) return "";
    if (j.result_expired) return el("span", { class: "muted", text: "expired" });
    return el("span", { class: j.shared ? "" : "muted", text: fmtDate(j.expires), title: j.shared ? "Kept a week from the share" : "Kept for the job's own lifetime; sharing it keeps it a week" });
  }

  const searchHash = (j) => "#" + new URLSearchParams({ q: j.query, earliest: j.earliest || "-24h", latest: j.latest || "now", job: j.id }).toString();

  function took(j) {
    if (j.state === "queued") return j.queue_ahead ? `${fmtNum(j.queue_ahead)} ahead` : "next";
    if (j.state === "running") {
      const p = j.progress;
      const secs = j.started ? Math.max(0, Math.round((Date.now() - Date.parse(j.started)) / 1000)) : 0;
      return `${secs} s` + (p ? `; ${fmtNum(p.read_rows)} rows read${p.total_rows ? ` of about ${fmtNum(p.total_rows)}` : ""}, ${fmtBytes(p.read_bytes)}` : "");
    }
    if (j.result) return fmtMS(j.result.elapsed_ms);
    if (j.started && j.finished) return fmtMS(Date.parse(j.finished) - Date.parse(j.started));
    return "";
  }
  function rowsOf(j) {
    if (j.result_expired) return el("span", { class: "muted", title: "The record stays a week; the rows went with the job's TTL", text: "result expired" });
    if (!j.result) return j.error ? el("span", { class: "badge fail", title: j.error.error, text: j.error.kind || "failed" }) : "";
    return `${fmtNum(j.result.count)}${j.result.limited ? " (capped)" : ""}${j.result.events ? " events" : ""}`;
  }

  // Share, or Copy link and Unshare, for a done job whose result is
  // still kept; the list holds only jobs the caller may manage.
  function shareButtons(j) {
    if (j.state !== "done" || j.result_expired || !j.result) return [];
    if (!j.shared) {
      const share = el("button", { class: "small", text: "Share", title: "Copy a link that opens these results on the search page without running the search again, for anyone signed in who may search, including people who cannot search the indexes they came from; keeps them for a week" });
      share.addEventListener("click", async () => { share.disabled = true; if (await L.shareJob(j, share)) setTimeout(() => renderList(true), 1200); else share.disabled = false; });
      return [share];
    }
    const copy = el("button", { class: "small", text: "Copy link", title: `Kept until ${fmtDate(j.shared_until)}` });
    copy.addEventListener("click", () => L.copyLink(L.jobShareLink(j), copy));
    const unshare = el("button", { class: "small", text: "Unshare", title: "Stop sharing; the job goes back to its own lifetime" });
    unshare.addEventListener("click", async () => { if (await L.unshareJob(j)) renderList(true); });
    return [copy, unshare];
  }

  async function renderList(keepScroll) {
    teardown();
    const box = root();
    const res = await api("/api/v1/jobs");
    if (!res.ok) return failed(box, res.body.error);
    const all = res.body.jobs || [];
    const admin = can("searches.admin");
    const q = filterText.toLowerCase();
    const rows = all.filter((j) => !q || j.query.toLowerCase().includes(q) || (j.user || "").toLowerCase().includes(q) || j.state.includes(q) || (j.shared && "shared".includes(q)));
    const filter = el("input", { placeholder: "query, state, shared" + (admin ? " or account" : ""), value: filterText });
    let typing = null;
    filter.addEventListener("input", () => { filterText = filter.value.trim(); clearTimeout(typing); typing = setTimeout(() => renderList(true), 250); });
    const cols = admin ? ["state", "account", "query", "range", "submitted", "took", "rows", "kept until", ""] : ["state", "query", "range", "submitted", "took", "rows", "kept until", ""];
    const table = rows.length ? grid(cols, rows, (c, j) => {
      switch (c) {
        case "state": return el("span", { class: "states" }, stateBadge(j), sharedBadge(j));
        case "account": return el("span", { text: j.user + (j.via === "token" ? " (token)" : "") });
        case "query": return el("a", { href: j.result_expired ? searchHash({ ...j, id: "" }) : searchHash(j), text: j.query, title: j.state === "done" && !j.result_expired ? "Open the results on the search page" : "Open on the search page (runs the search again)", class: "q" });
        case "range": return el("span", { text: `${j.earliest} to ${j.latest}` });
        case "submitted": return el("span", { text: ago(j.created), title: j.created });
        case "took": return el("span", { text: took(j) });
        case "rows": return rowsOf(j);
        case "kept until": return keptUntil(j);
        case "": {
          const btn = el("button", { class: "small" + (FINISHED.has(j.state) ? "" : " danger"), text: FINISHED.has(j.state) ? "Delete" : "Cancel",
            title: FINISHED.has(j.state) ? "Forget this job and its results" + (j.shared ? "; its link stops working" : "") : "Stop this search (its ClickHouse query is killed) and forget the job" });
          btn.addEventListener("click", async () => {
            const r = await api(`/api/v1/jobs/${encodeURIComponent(j.id)}`, { method: "DELETE" });
            if (!r.ok) alert(r.body.error);
            renderList(true);
          });
          return el("span", { class: "actions" }, ...shareButtons(j), btn);
        }
      }
      return null;
    }) : el("p", { class: "muted", text: all.length ? "No job matches the filter." : "No jobs: a search run from the search page, a dashboard's base search or a script's job shows here while it queues, runs and keeps its results (ten minutes after it finishes, unless asked otherwise)." });
    // The query column shows the first line of long queries whole on hover.
    table.querySelectorAll && table.querySelectorAll("td a.q").forEach((a) => { a.title = a.textContent; a.closest("td").classList.add("q"); });
    const shared = all.filter((j) => j.shared).length;
    const counts = el("p", { class: "counts", text: `${fmtNum(res.body.queued)} queued, ${fmtNum(res.body.running)} running, ${fmtNum(res.body.kept)} finished with results kept` + (admin ? ", every account's" : "") +
      (shared ? `; ${fmtNum(shared)} shared` : "") + "." });
    const y = keepScroll ? window.scrollY : 0;
    box.replaceChildren(
      el("h2", { text: "Search jobs" }),
      el("p", { class: "muted" }, "Every search runs as a job: it queues when the host is busy instead of being refused, shows how far its query has come, and keeps its results for a while so they can be opened again without running it. A job that ends is kept in ClickHouse, so it is here after a restart and on every engine of a cluster; its record stays a week. Share copies a link to a done job's results for anyone signed in who may search, including people who cannot search the indexes they came from, and keeps them a week from the share.",
        "Scripts submit jobs at ", el("code", { text: "POST /api/v1/jobs" }), " (", docLink("JOBS.md"), ")."),
      counts,
      el("div", { class: "form inline" }, el("label", null, "Filter", filter)),
      table);
    if (keepScroll) window.scrollTo(0, y);
    // Refresh while something is queued or running.
    if (all.some((j) => !FINISHED.has(j.state))) timer = setTimeout(() => { if (location.hash.replace(/^#/, "").startsWith("jobs")) renderList(true); }, 2000);
  }

  window.LoglineJobs = { route, teardown };
})();
