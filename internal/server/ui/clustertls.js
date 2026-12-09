/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Cluster page's Encryption section (docs/CLUSTER.md, "Encrypting
   the cluster's own traffic"): where the cluster's own traffic is, each
   node's level, this node's certificates, and for operations.run the
   next step and the step back, each previewed first and confirmed by
   typing the step's name, then run as a job through the root helper
   (ops.js); the rotation of the certificates; and a witness's
   certificate file with the commands to install it there. Loaded after
   ops.js. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, fmtDate } = L;
  const can = (c) => L.can(c);
  const badge = (kind, text) => el("span", { class: "badge " + kind, text });

  const STAGE = {
    plain: "Plain: the Keepers' client and Raft traffic is not encrypted, and no node asks the others for a certificate. ClickHouse's own ports between the nodes are TLS.",
    certs: "Certificates in place: every node has one with the client purpose and presents it; the Keepers' traffic is not encrypted yet.",
    keeper: "Raft over TLS: the Keepers speak TLS to each other; their clients still use the plain port.",
    clients: "Encrypted: the Keepers' client and Raft traffic is TLS. The nodes do not ask for certificates yet.",
    strict: "Encrypted and authenticated: every node asks for a certificate from the cluster's CA.",
  };

  function render(box, c) {
    if (!box) return;
    const t = c.tls;
    if (!t) return box.replaceChildren();
    // The forms are drawn once per stage, so a refresh does not close a
    // preview the operator is reading.
    const key = `${c.id}:${t.stage}:${t.mixed}:${t.step ? t.step.name : ""}:${(c.nodes || []).map((n) => n.tls).join("")}`;
    if (box.dataset.drawn === key) return;
    box.dataset.drawn = key;
    const kind = t.authenticated ? "ok" : "warn";
    const parts = [el("p", null, badge(kind, t.authenticated ? "authenticated" : t.encrypted ? "encrypted" : "plain text"), " ", STAGE[t.stage] || t.stage,
      t.mixed ? el("span", { class: "muted", text: " A step is under way or stopped part way: the next step or the step back goes on from there." }) : null)];
    if (t.step) parts.push(el("p", { class: "notice", text: `Step "${t.step.name}" runs on ${t.step.by} since ${fmtDate(t.step.started)}${t.step.at && !t.step.at.startsWith("0001") ? `; the flip is at ${fmtDate(t.step.at)} (${(t.step.batch || []).join(", ")})` : ""}.` }));
    const rows = (c.nodes || []).map((n) => el("tr", null, el("td", { text: n.name + (n.this ? " (this node)" : "") }), el("td", { text: n.roles.join(", ") }), el("td", { text: n.tls_name || "plain" })));
    parts.push(el("div", { class: "table-wrap" }, el("table", { class: "grid" }, el("thead", null, el("tr", null, ...["node", "roles", "TLS"].map((h) => el("th", { text: h })))), el("tbody", null, ...rows))));
    if ((t.certs || []).length) {
      parts.push(el("p", { class: "muted small-note", text: "This node's certificates: " + t.certs.map((x) => x.error ? `${x.what}: ${x.error}` : `${x.what} until ${fmtDate(x.not_after)}${x.client ? "" : " (server purpose alone)"}`).join("; ") + (t.rotated && !t.rotated.startsWith("0001") ? `; last rotated ${fmtDate(t.rotated)}` : "") }));
    }
    const work = el("div");
    if (can("operations.run") && window.LoglineOps) {
      const btns = [];
      if (t.next) btns.push(el("button", { class: "primary", type: "button", text: "Next step: preview", onclick: () => flow(work, "enable", c) }));
      if (t.back) btns.push(el("button", { type: "button", text: "Step back: preview", onclick: () => flow(work, "disable", c) }));
      if (t.stage !== "plain" || t.mixed) btns.push(el("button", { type: "button", text: "Rotate certificates", onclick: () => rotate(work, c) }));
      parts.push(el("div", { class: "actions" }, ...btns));
      parts.push(el("p", { class: "muted small-note", text: "Each step says what it restarts and how long writes may pause before it runs. It checks every node and the quorum first, refuses while a node is down, and undoes itself if the quorum or writes do not come back. Nothing changes on an upgrade: the steps run only from here or from `logline cluster tls`." }));
    }
    parts.push(work);
    box.replaceChildren(...parts);
  }

  function planView(plan) {
    const parts = [el("h4", { text: plan.title || plan.step })];
    if ((plan.refusals || []).length) parts.push(el("div", { class: "notice refusal" }, el("strong", { text: "Refused. Nothing will change until this is dealt with:" }),
      el("ul", null, ...plan.refusals.map((r) => el("li", null, el("span", { text: r.why }), el("br"), el("span", { class: "refusal-first", text: "First: " + r.first }))))));
    for (const s of plan.says || []) parts.push(el("p", { text: s }));
    if ((plan.phases || []).length) parts.push(el("p", null, el("strong", { text: "In order" })), el("ol", { class: "plan-steps" }, ...plan.phases.map((ph) => el("li", { text: `${ph.says} (${ph.flip ? "restart together: the flip" : ph.restart ? "restart" : "reload"})` }))));
    if (plan.pause) parts.push(el("p", null, el("strong", { text: "Writes may pause: " }), plan.pause));
    if ((plan.warnings || []).length) parts.push(el("p", null, el("strong", { text: "Warnings" })), el("ul", null, ...plan.warnings.map((w) => el("li", { text: w }))));
    if ((plan.bundles || []).length) parts.push(el("p", { text: `Witnesses without a certificate: ${plan.bundles.join(", ")}. The step writes each a file on this node to copy there and install.` }));
    return el("div", { class: "plan" }, ...parts);
  }

  const TITLES = {
    certs: "Step 1 of 4, certificates", keeper: "Step 2 of 4, Keeper over TLS", clients: "Step 3 of 4, the Keeper clients on TLS", strict: "Step 4 of 4, certificates required",
    "strict-off": "Back from step 4", "clients-off": "Back from step 3", "keeper-off": "Back from step 2", "certs-off": "Back from step 1",
  };

  async function flow(box, way, c) {
    const holder = el("div"), confirmBox = el("div"), jobBox = el("div");
    box.replaceChildren(el("div", { class: "panel change" }, el("p", { class: "muted", text: "Working out the step: every node, Keeper and replica is asked now; nothing changes." }), holder, confirmBox, jobBox));
    const j = await window.LoglineOps.run(holder, `cluster-tls-${way}-check`, {});
    if (!j) return;
    let res;
    try { res = JSON.parse(j.stdout || ""); } catch (e) { res = null; }
    const plan = res && (res.plans || [])[0];
    if (!plan || !plan.step) {
      holder.replaceChildren(el("p", { class: "error", text: (res && res.error) || j.error || (plan ? "nothing to do" : "the preview did not run") }));
      return;
    }
    plan.title = TITLES[plan.step] || plan.step;
    const details = el("details", { class: "small-note" }, el("summary", { text: "The preview's job" }), el("pre", { class: "job-output", text: j.stdout || "" }));
    box.firstChild.replaceChildren(planView(plan), details, confirmBox, jobBox);
    if ((plan.refusals || []).length) return;
    const name = el("input", { type: "text", spellcheck: "false", autocomplete: "off", placeholder: plan.step, "aria-label": "the step's name" });
    const go = el("button", { class: "primary danger", type: "button", text: `Run ${plan.step}`, disabled: "" });
    name.addEventListener("input", () => { go.disabled = name.value.trim() !== plan.step; });
    go.addEventListener("click", async () => {
      go.disabled = true; name.disabled = true;
      const end = await window.LoglineOps.run(jobBox, `cluster-tls-${way}`, { step: plan.step, confirm: name.value.trim() });
      name.disabled = false;
      if (end && end.state === "done" && (plan.bundles || []).length) jobBox.append(witnessCommands(plan.bundles));
    });
    confirmBox.replaceChildren(el("div", { class: "panel confirm" }, el("div", { class: "form wide" },
      el("p", null, `It runs as a job on ${c.this}, the node you are signed in to: leave the page and come back to follow it in Recent steps. To go ahead, type the step's name, `, el("strong", { text: plan.step }), "."),
      el("div", { class: "form-grid" }, el("label", null, "The step's name", name)),
      el("div", { class: "actions" }, go))));
  }

  function witnessCommands(names) {
    const out = el("div");
    for (const n of names) {
      out.append(el("p", { text: `The witness ${n} has no CA key: its certificate is in /root/tls-${n}.json on this node (root's alone; it holds the key). Copy it there and install it, then run the next step:` }),
        window.LoglineOps.copyBlock(`scp /root/tls-${n}.json root@<${n}'s address>:/root/`),
        window.LoglineOps.copyBlock(`sudo logline cluster tls install --bundle /root/tls-${n}.json`));
    }
    return out;
  }

  async function rotate(box, c) {
    const jobBox = el("div");
    const go = el("button", { class: "primary", type: "button", text: "Rotate now" });
    box.replaceChildren(el("div", { class: "panel change" },
      el("p", { text: "Every data and ingest node issues itself new certificates from the cluster's CA; ClickHouse reloads them and nothing restarts. Each witness gets a new certificate file to install there." }),
      el("div", { class: "actions" }, go), jobBox));
    go.addEventListener("click", async () => {
      go.disabled = true;
      const end = await window.LoglineOps.run(jobBox, "cluster-tls-rotate", {});
      const witnesses = (c.nodes || []).filter((n) => n.roles.includes("witness") && !n.roles.includes("engine") && n.tls > 0).map((n) => n.name);
      if (end && end.state === "done" && witnesses.length) jobBox.append(witnessCommands(witnesses));
    });
  }

  window.LoglineClusterTLS = { render };
})();
