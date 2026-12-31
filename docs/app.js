(() => {
  const statusClass = (status) => `badge badge-${status.toLowerCase()}`;

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  const renderIdentifiers = (ids) => {
    const wrap = el("div", "id-list");
    const fields = [
      ["User ID", ids.user_id ? [ids.user_id] : []],
      ["Names", ids.names || []],
      ["Emails", ids.emails || []],
      ["Phones", ids.phones || []],
      ["Email Hashes", ids.email_hashes || []],
    ];
    for (const [label, vals] of fields) {
      const row = el("div", "id-row");
      row.appendChild(el("span", "id-key", label));
      const chips = el("div", "chip-wrap");
      if (!vals.length) {
        chips.appendChild(el("span", "muted", "None"));
      } else {
        for (const v of vals) {
          chips.appendChild(el("span", "chip", v));
        }
      }
      row.appendChild(chips);
      wrap.appendChild(row);
    }
    return wrap;
  };

  const renderActivities = (activities) => {
    if (!activities.length) {
      return el("div", "empty-state", "No explicitly linked activity records at or before audit_at.");
    }
    const container = el("div");
    for (const a of activities) {
      const card = el("div", "item-card");
      const head = el("div", "item-head");
      head.appendChild(el("span", "mono", `${a.activity_id} · ${a.event_type}`));
      head.appendChild(el("span", "badge badge-neutral", a.reported_result));
      card.appendChild(head);
      card.appendChild(el("div", "muted mono", `${a.event_time} · ${a.target_system}/${a.resource_id}`));
      card.appendChild(el("div", "", a.details));
      container.appendChild(card);
    }
    return container;
  };

  const renderEvidence = (items) => {
    if (!items.length) {
      return el("div", "empty-state", "No evidence records matched this subject at or before audit_at.");
    }
    const container = el("div");
    for (const ev of items) {
      const card = el("div", "item-card");
      const head = el("div", "item-head");
      head.appendChild(el("span", "mono", `${ev.file_id} · ${ev.system_id}/${ev.resource_id}`));
      head.appendChild(el("span", "badge badge-neutral", ev.captured_at));
      card.appendChild(head);

      const meta = el("div", "chip-wrap");
      meta.appendChild(el("span", "chip", ev.file_path));
      if (ev.data_category) meta.appendChild(el("span", "chip", `category:${ev.data_category}`));
      if (ev.status) meta.appendChild(el("span", "chip", `status:${ev.status}`));
      for (const k of ev.matched_keys || []) {
        meta.appendChild(el("span", "chip", `matched:${k}`));
      }
      for (const l of ev.linked_resource_ids || []) {
        meta.appendChild(el("span", "chip", `linked_ref:${l}`));
      }
      card.appendChild(meta);

      if (ev.snippet) {
        card.appendChild(el("pre", "snippet", ev.snippet));
      }
      container.appendChild(card);
    }
    return container;
  };

  const renderStepsTable = (steps, emptyMessage) => {
    if (!steps.length) {
      return el("div", "empty-state", emptyMessage);
    }
    const wrap = el("div", "table-wrap");
    const table = el("table");
    const thead = el("thead");
    const hrow = el("tr");
    for (const col of ["#", "Operation", "System", "Resource", "State", "Evidence ID"]) {
      hrow.appendChild(el("th", "", col));
    }
    thead.appendChild(hrow);
    table.appendChild(thead);

    const tbody = el("tbody");
    for (const s of steps) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", String(s.step_no)));
      tr.appendChild(el("td", "mono", s.operation));
      tr.appendChild(el("td", "mono", s.system_id));
      tr.appendChild(el("td", "mono", s.resource_id));
      tr.appendChild(el("td", "mono", s.state));
      tr.appendChild(el("td", "mono", s.evidence_id || "—"));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  };

  const replaceChildren = (id, node) => {
    const target = document.getElementById(id);
    target.innerHTML = "";
    target.appendChild(node);
  };

  const selectCase = (cases, caseId) => {
    const c = cases.find((x) => x.case_id === caseId);
    if (!c) return;

    document.querySelectorAll(".case-tab").forEach((btn) => {
      btn.setAttribute("aria-selected", btn.dataset.caseId === caseId ? "true" : "false");
    });

    document.getElementById("case-detail").hidden = false;
    document.getElementById("detail-case-id").textContent = c.case_id;

    const statusBadge = document.getElementById("detail-status-badge");
    statusBadge.className = statusClass(c.deletion_status);
    statusBadge.textContent = c.deletion_status;

    const authBadge = document.getElementById("detail-auth-badge");
    authBadge.textContent = c.deletion_authorized ? "Deletion Authorized" : "Not a Deletion Request";

    document.getElementById("detail-email").textContent = c.email;
    document.getElementById("detail-reported").textContent = `${c.reported_status} (${c.reported_at})`;
    document.getElementById("detail-audit-at").textContent = c.audit_at;
    document.getElementById("detail-request-text").textContent = c.request_text;

    const excluded = c.evidence_excluded_after_cutoff || [];
    const cutoffNote = document.getElementById("excluded-cutoff-note");
    if (excluded.length) {
      cutoffNote.hidden = false;
      cutoffNote.textContent = `Excluded ${excluded.length} file(s) captured after audit_at: ${excluded.map((x) => x.file_id).join(", ")}`;
    } else {
      cutoffNote.hidden = true;
    }

    replaceChildren("identifiers-body", renderIdentifiers(c.identifiers));
    replaceChildren("activities-body", renderActivities(c.activities_matched));
    replaceChildren("evidence-body", renderEvidence(c.evidence_matched));

    document.getElementById("findings-count").textContent = String(c.findings.length);
    document.getElementById("remediations-count").textContent = String(c.remediations.length);
    document.getElementById("verifications-count").textContent = String(c.verifications.length);

    let emptyReason = "None.";
    if (c.deletion_status === "NOT_APPLICABLE") {
      emptyReason = "Request does not authorize deletion (NOT_APPLICABLE).";
    } else if (c.deletion_status === "INSUFFICIENT_EVIDENCE") {
      emptyReason = "Cannot prove deletion COMPLETE without a verified account or tombstone record (INSUFFICIENT_EVIDENCE).";
    } else if (c.deletion_status === "COMPLETE") {
      emptyReason = "No findings or remediation needed; all discovered records comply at audit_at.";
    }

    replaceChildren("findings-body", renderStepsTable(c.findings, emptyReason));
    replaceChildren("remediations-body", renderStepsTable(c.remediations, emptyReason));
    replaceChildren("verifications-body", renderStepsTable(c.verifications, emptyReason));
  };

  fetch("data.json")
    .then((res) => {
      if (!res.ok) throw new Error(`Failed to load data.json (${res.status})`);
      return res.json();
    })
    .then((payload) => {
      const cases = payload.cases || [];
      document.getElementById("case-count").textContent = `${cases.length} synthetic cases`;
      const tabs = document.getElementById("case-tabs");
      for (const c of cases) {
        const btn = el("button", "case-tab");
        btn.type = "button";
        btn.role = "tab";
        btn.dataset.caseId = c.case_id;
        btn.setAttribute("aria-selected", "false");
        btn.appendChild(el("span", "case-tab-id", c.case_id));
        btn.appendChild(el("span", statusClass(c.deletion_status), c.deletion_status));
        btn.appendChild(el("span", "case-tab-email", c.email));
        btn.addEventListener("click", () => selectCase(cases, c.case_id));
        tabs.appendChild(btn);
      }
      if (cases.length) {
        selectCase(cases, cases[0].case_id);
      }
    })
    .catch((err) => {
      const box = document.getElementById("case-error");
      box.hidden = false;
      box.textContent = `Could not load demo data: ${err.message}. Serve docs/ over HTTP (e.g., python -m http.server 8000 --directory docs).`;
    });
})();
