(function () {
  "use strict";

  // Centralized state store (frontend-patterns reducer discipline)
  const initialState = {
    activeTab: "gate",
    cliDrawerOpen: false,
    loading: {},
    results: {},
    errors: {},
  };

  let state = { ...initialState };
  const inflightControllers = new Map();

  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
  const formsByCmd = new Map();
  document.querySelectorAll(".runner-form").forEach((form) => {
    formsByCmd.set(form.dataset.cmd, form);
  });

  const srStatus = document.getElementById("sr-status");
  const cliDrawer = document.getElementById("cli-drawer");
  const cliPreview = document.getElementById("cli-preview");
  const toggleCliBtn = document.getElementById("toggle-cli-drawer");
  const copyCliBtn = document.getElementById("copy-cli-btn");

  function announce(message) {
    srStatus.textContent = "";
    window.requestAnimationFrame(() => {
      srStatus.textContent = message;
    });
  }

  function dispatch(action) {
    switch (action.type) {
      case "SELECT_TAB":
        state = { ...state, activeTab: action.tab };
        syncTabs(action.moveFocus);
        syncCliPreview();
        break;
      case "TOGGLE_CLI_DRAWER":
        state = { ...state, cliDrawerOpen: !state.cliDrawerOpen };
        syncCliDrawer();
        syncCliPreview();
        break;
      case "RUN_START":
        state = {
          ...state,
          loading: { ...state.loading, [action.cmd]: true },
          errors: { ...state.errors, [action.cmd]: null },
        };
        syncFormState(action.cmd);
        break;
      case "RUN_SUCCESS":
        state = {
          ...state,
          loading: { ...state.loading, [action.cmd]: false },
          results: { ...state.results, [action.cmd]: action.data },
          errors: { ...state.errors, [action.cmd]: null },
        };
        syncFormState(action.cmd);
        renderEvidence(action.cmd);
        break;
      case "RUN_ERROR":
        state = {
          ...state,
          loading: { ...state.loading, [action.cmd]: false },
          errors: { ...state.errors, [action.cmd]: action.error },
        };
        syncFormState(action.cmd);
        renderEvidence(action.cmd);
        break;
      default:
        break;
    }
  }

  function syncTabs(moveFocus) {
    tabs.forEach((tab) => {
      const selected = tab.dataset.tab === state.activeTab;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      if (selected && moveFocus) {
        tab.focus();
      }
    });
    panels.forEach((panel) => {
      panel.hidden = panel.id !== `panel-${state.activeTab}`;
    });
  }

  function syncCliDrawer() {
    cliDrawer.hidden = !state.cliDrawerOpen;
    toggleCliBtn.setAttribute("aria-expanded", String(state.cliDrawerOpen));
  }

  function readFormPayload(form) {
    const payload = {};
    for (const field of Array.from(form.elements)) {
      if (!field.name) continue;
      if (field.type === "checkbox") {
        payload[field.name] = field.checked;
      } else if (field.type === "number") {
        payload[field.name] = field.value === "" ? 0 : Number(field.value);
      } else {
        const trimmed = field.value.trim();
        if (trimmed !== "" || field.required) {
          payload[field.name] = trimmed;
        }
      }
    }
    return payload;
  }

  function buildCliCommand(cmd, payload) {
    const parts = ["sig-ci", cmd];
    for (const [key, val] of Object.entries(payload)) {
      if (val === undefined || val === null || val === "") continue;
      const flag = "--" + key.replace(/_/g, "-");
      if (typeof val === "boolean") {
        if (val) parts.push(flag);
      } else {
        const str = String(val);
        parts.push(flag, /\s/.test(str) ? `"${str}"` : str);
      }
    }
    return parts.join(" ");
  }

  function syncCliPreview() {
    const form = formsByCmd.get(state.activeTab);
    if (!form) return;
    cliPreview.textContent = buildCliCommand(state.activeTab, readFormPayload(form));
  }

  function syncFormState(cmd) {
    const form = formsByCmd.get(cmd);
    if (!form) return;
    const btn = form.querySelector('button[type="submit"]');
    const feedback = document.getElementById(`feedback-${cmd}`);
    const isBusy = Boolean(state.loading[cmd]);

    btn.disabled = isBusy;
    if (isBusy) {
      btn.setAttribute("aria-busy", "true");
      feedback.textContent = "Running...";
      feedback.classList.remove("is-error");
    } else {
      btn.removeAttribute("aria-busy");
      if (state.errors[cmd]) {
        feedback.textContent = state.errors[cmd];
        feedback.classList.add("is-error");
      } else if (state.results[cmd]) {
        feedback.textContent = "Complete.";
        feedback.classList.remove("is-error");
      } else {
        feedback.textContent = "";
        feedback.classList.remove("is-error");
      }
    }
  }

  // DOM builder helpers (safe textContent only — zero innerHTML injection)
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function createMetricCell(label, value, sub, variant) {
    const cls = variant ? `metric-cell ${variant}` : "metric-cell";
    const cell = el("div", cls);
    cell.appendChild(el("div", "metric-label", label));
    cell.appendChild(el("div", "metric-value", value));
    if (sub) cell.appendChild(el("div", "metric-sub", sub));
    return cell;
  }

  function createTrackRow(label, readout, pct, fillVariant) {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const row = el("div", "track-row");

    const meta = el("div", "track-meta");
    meta.appendChild(el("span", "track-label-chip", label));
    meta.appendChild(el("span", null, readout));
    row.appendChild(meta);

    const rail = el("div", "track-rail");
    rail.setAttribute("role", "img");
    rail.setAttribute("aria-label", `${label}: ${readout}`);
    const fill = el("div", fillVariant ? `track-fill ${fillVariant}` : "track-fill");
    fill.style.width = `${clamped}%`;
    rail.appendChild(fill);
    row.appendChild(rail);

    return row;
  }

  function createTable(headers, rows, monoColumns) {
    const monoSet = new Set(monoColumns || []);
    const wrap = el("div", "table-wrap");
    const table = el("table");

    const thead = el("thead");
    const hRow = el("tr");
    headers.forEach((h) => {
      const th = el("th", null, h);
      th.scope = "col";
      hRow.appendChild(th);
    });
    thead.appendChild(hRow);
    table.appendChild(thead);

    const tbody = el("tbody");
    rows.forEach((row) => {
      const tr = el("tr");
      row.forEach((val, idx) => {
        const td = el("td", monoSet.has(idx) ? "mono-cell" : null, val);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function buildEvidenceFrame(verdictText, verdictClass, summaryText, bodyNodes) {
    const frame = el("div", "evidence-frame");
    const header = el("div", "evidence-header");
    header.appendChild(el("span", `verdict-tag ${verdictClass}`, verdictText));
    header.appendChild(el("span", "evidence-summary-text", summaryText));
    frame.appendChild(header);

    const body = el("div", "evidence-body");
    bodyNodes.forEach((node) => body.appendChild(node));
    frame.appendChild(body);
    return frame;
  }

  function renderEvidence(cmd) {
    const slot = document.getElementById(`results-${cmd}`);
    slot.replaceChildren();

    const err = state.errors[cmd];
    if (err) {
      slot.appendChild(
        buildEvidenceFrame("ERROR", "is-fail", err, [])
      );
      return;
    }

    const data = state.results[cmd];
    if (!data) return;

    if (cmd === "gate") {
      const nodes = [];
      const strip = el("div", "metric-strip");
      strip.appendChild(
        createMetricCell(
          "Attack Recall",
          `${data.attack_recall_pct.toFixed(1)}%`,
          `${data.attack_detected}/${data.attack_total} events`,
          data.passed ? null : "is-fail"
        )
      );
      strip.appendChild(
        createMetricCell(
          "Benign False Positives",
          `${data.benign_fp_pct.toFixed(1)}%`,
          `${data.benign_fp}/${data.benign_total} events`,
          data.benign_fp > 0 ? "is-fail" : null
        )
      );
      strip.appendChild(
        createMetricCell(
          "Attack Artifacts",
          `${data.artifacts_detected}/${data.artifacts_total}`,
          "YARA payloads"
        )
      );
      strip.appendChild(
        createMetricCell(
          "Benign Artifact FPs",
          `${data.benign_artifacts_fp}/${data.benign_artifacts_total}`,
          "YARA safe corpus",
          data.benign_artifacts_fp > 0 ? "is-fail" : null
        )
      );
      nodes.push(strip);

      const tracks = el("div", "track-list");
      tracks.appendChild(
        createTrackRow(
          "Attack Recall",
          `${data.attack_recall_pct.toFixed(1)}% (${data.attack_detected}/${data.attack_total})`,
          data.attack_recall_pct,
          data.attack_recall_pct >= 100 ? null : "is-amber"
        )
      );
      tracks.appendChild(
        createTrackRow(
          "Benign False Positive Rate",
          `${data.benign_fp_pct.toFixed(1)}% (${data.benign_fp}/${data.benign_total})`,
          data.benign_fp_pct,
          data.benign_fp > 0 ? "is-fail" : null
        )
      );
      nodes.push(tracks);

      const fpEntries = Object.entries(data.false_positives_by_rule || {});
      if (fpEntries.length > 0) {
        const block = el("div");
        block.appendChild(el("h3", "evidence-subheading", "False Positives by Rule"));
        block.appendChild(
          createTable(
            ["Rule ID", "Benign Events"],
            fpEntries.map(([ruleId, evts]) => [ruleId, evts.join(", ")]),
            [0]
          )
        );
        nodes.push(block);
      }

      slot.appendChild(
        buildEvidenceFrame(
          data.passed ? "PASS" : "FAIL",
          data.passed ? "is-pass" : "is-fail",
          data.passed
            ? "All recall and false-positive thresholds satisfied."
            : "One or more regression thresholds were violated.",
          nodes
        )
      );
      return;
    }

    if (cmd === "diff") {
      const nodes = [];
      const strip = el("div", "metric-strip");
      strip.appendChild(
        createMetricCell(
          "FP Reduction",
          `${data.fp_reduction_pct.toFixed(1)}%`,
          `${data.baseline_benign_fp} -> ${data.tuned_benign_fp} false alarms`
        )
      );
      strip.appendChild(
        createMetricCell(
          "Tuned Recall",
          `${data.tuned_recall_pct.toFixed(1)}%`,
          `${data.tuned_attack_hits}/${data.attack_events} threats`
        )
      );
      strip.appendChild(
        createMetricCell(
          "Baseline FP Rate",
          `${data.baseline_fp_pct.toFixed(1)}%`,
          `${data.baseline_benign_fp}/${data.benign_events} benign`,
          "is-warn"
        )
      );
      strip.appendChild(
        createMetricCell(
          "Tuned FP Rate",
          `${data.tuned_fp_pct.toFixed(1)}%`,
          `${data.tuned_benign_fp}/${data.benign_events} benign`
        )
      );
      nodes.push(strip);

      const tracks = el("div", "track-list");
      tracks.appendChild(
        createTrackRow(
          "Baseline Benign FP",
          `${data.baseline_fp_pct.toFixed(1)}% (${data.baseline_benign_fp}/${data.benign_events})`,
          data.baseline_fp_pct,
          "is-amber"
        )
      );
      tracks.appendChild(
        createTrackRow(
          "Tuned Benign FP",
          `${data.tuned_fp_pct.toFixed(1)}% (${data.tuned_benign_fp}/${data.benign_events})`,
          data.tuned_fp_pct,
          data.tuned_benign_fp > 0 ? "is-fail" : null
        )
      );
      nodes.push(tracks);

      if (Array.isArray(data.rule_breakdowns) && data.rule_breakdowns.length > 0) {
        const block = el("div");
        block.appendChild(el("h3", "evidence-subheading", "Rule-by-Rule Breakdown"));
        block.appendChild(
          createTable(
            ["Rule ID", "Title", "Baseline Hits", "Tuned Hits", "Baseline FP", "Tuned FP"],
            data.rule_breakdowns.map((r) => [
              r.rule_id,
              r.title,
              r.baseline_attack_hits,
              r.tuned_attack_hits,
              r.baseline_benign_fp,
              r.tuned_benign_fp,
            ]),
            [0, 2, 3, 4, 5]
          )
        );
        nodes.push(block);
      }

      slot.appendChild(
        buildEvidenceFrame(
          "DIFF",
          "is-pass",
          `Reduced benign false positives by ${data.fp_reduction_pct.toFixed(1)}% while maintaining ${data.tuned_recall_pct.toFixed(1)}% attack recall.`,
          nodes
        )
      );
      return;
    }

    if (cmd === "replay") {
      const nodes = [];
      const strip = el("div", "metric-strip");
      strip.appendChild(createMetricCell("Sigma Rules", data.sigma_rules_loaded));
      strip.appendChild(
        createMetricCell("Matched Events", `${data.matched_events}/${data.total_events}`)
      );
      strip.appendChild(createMetricCell("YARA Rules", data.yara_rules_loaded));
      strip.appendChild(
        createMetricCell("Matched Artifacts", `${data.matched_artifacts}/${data.total_artifacts}`)
      );
      nodes.push(strip);

      const sigmaHits = Object.entries(data.sigma_rule_hits || {});
      if (sigmaHits.length > 0) {
        const block = el("div");
        block.appendChild(el("h3", "evidence-subheading", "Sigma Rule Hits"));
        block.appendChild(createTable(["Rule ID", "Hits"], sigmaHits, [0, 1]));
        nodes.push(block);
      }

      const yaraHits = Object.entries(data.yara_rule_hits || {});
      if (yaraHits.length > 0) {
        const block = el("div");
        block.appendChild(el("h3", "evidence-subheading", "YARA Rule Hits"));
        block.appendChild(createTable(["Rule Name", "Hits"], yaraHits, [0, 1]));
        nodes.push(block);
      }

      slot.appendChild(
        buildEvidenceFrame(
          "REPLAY",
          "is-neutral",
          `Evaluated ${data.total_events} events and ${data.total_artifacts} artifacts.`,
          nodes
        )
      );
      return;
    }

    if (cmd === "validate") {
      const strip = el("div", "metric-strip");
      strip.appendChild(createMetricCell("Valid Sigma Rules", data.sigma_rules));
      strip.appendChild(createMetricCell("Valid YARA Rules", data.yara_rules));
      slot.appendChild(
        buildEvidenceFrame(
          "PASS",
          "is-pass",
          `Validated ${data.sigma_rules} Sigma and ${data.yara_rules} YARA rules with zero schema or tag violations.`,
          [strip]
        )
      );
      return;
    }

    if (cmd === "bench") {
      const nodes = [];
      const strip = el("div", "metric-strip");
      strip.appendChild(
        createMetricCell(
          "Throughput",
          `${Math.round(data.throughput_eps).toLocaleString()} /s`,
          `${data.iterations} iterations`
        )
      );
      strip.appendChild(
        createMetricCell("Compile Time", `${data.compile_time_ms.toFixed(2)} ms`, `${data.rules_compiled} rules`)
      );
      strip.appendChild(createMetricCell("Mean Latency", `${data.mean_ns} ns`, "per event"));
      strip.appendChild(
        createMetricCell("p99 Latency", `${data.p99_ns} ns`, `p50: ${data.p50_ns} ns / p95: ${data.p95_ns} ns`)
      );
      nodes.push(strip);

      const maxNs = Math.max(data.p99_ns || 1, 1);
      const tracks = el("div", "track-list");
      tracks.appendChild(createTrackRow("p50 Latency", `${data.p50_ns} ns`, (data.p50_ns / maxNs) * 100));
      tracks.appendChild(createTrackRow("p95 Latency", `${data.p95_ns} ns`, (data.p95_ns / maxNs) * 100, "is-amber"));
      tracks.appendChild(createTrackRow("p99 Latency", `${data.p99_ns} ns`, 100, "is-amber"));
      nodes.push(tracks);

      slot.appendChild(
        buildEvidenceFrame(
          "BENCH",
          "is-neutral",
          `Compiled ${data.rules_compiled} rules in ${data.compile_time_ms.toFixed(2)} ms across ${data.total_events} replayed events.`,
          nodes
        )
      );
    }
  }

  // Event bindings
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => {
      dispatch({ type: "SELECT_TAB", tab: tab.dataset.tab, moveFocus: false });
    });

    tab.addEventListener("keydown", (event) => {
      let nextIndex = null;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") nextIndex = 0;
      else if (event.key === "End") nextIndex = tabs.length - 1;

      if (nextIndex !== null) {
        event.preventDefault();
        dispatch({ type: "SELECT_TAB", tab: tabs[nextIndex].dataset.tab, moveFocus: true });
      }
    });
  });

  toggleCliBtn.addEventListener("click", () => {
    dispatch({ type: "TOGGLE_CLI_DRAWER" });
  });

  copyCliBtn.addEventListener("click", async () => {
    const text = cliPreview.textContent || "";
    try {
      await navigator.clipboard.writeText(text);
      copyCliBtn.textContent = "Copied";
      announce("Copied equivalent CLI command to clipboard.");
      window.setTimeout(() => {
        copyCliBtn.textContent = "Copy";
      }, 1600);
    } catch {
      announce("Clipboard copy unavailable. Select and copy the command manually.");
    }
  });

  formsByCmd.forEach((form, cmd) => {
    form.addEventListener("input", (event) => {
      if (event.target && event.target.hasAttribute("aria-invalid")) {
        event.target.removeAttribute("aria-invalid");
      }
      if (cmd === state.activeTab) {
        syncCliPreview();
      }
    });

    form.addEventListener("submit", async (event) => {
      event.preventDefault();

      // Client-side required field validation with accessible aria-invalid markers
      let firstInvalid = null;
      for (const field of Array.from(form.elements)) {
        if (field.required && field.value.trim() === "") {
          field.setAttribute("aria-invalid", "true");
          if (!firstInvalid) firstInvalid = field;
        } else if (field.hasAttribute("aria-invalid")) {
          field.removeAttribute("aria-invalid");
        }
      }
      if (firstInvalid) {
        firstInvalid.focus();
        const msg = "Fill in all required path and threshold fields before running.";
        dispatch({ type: "RUN_ERROR", cmd, error: msg });
        announce(msg);
        return;
      }

      if (inflightControllers.has(cmd)) {
        inflightControllers.get(cmd).abort();
      }
      const controller = new AbortController();
      inflightControllers.set(cmd, controller);

      dispatch({ type: "RUN_START", cmd });
      announce(`Running ${cmd} check.`);

      try {
        const resp = await fetch(form.dataset.endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(readFormPayload(form)),
          signal: controller.signal,
        });
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || `Request failed with status ${resp.status}`);
        }
        dispatch({ type: "RUN_SUCCESS", cmd, data });
        announce(`Completed ${cmd} check.`);
      } catch (err) {
        if (err && err.name === "AbortError") return;
        const message = err && err.message ? err.message : "Unexpected error";
        dispatch({ type: "RUN_ERROR", cmd, error: message });
        announce(`Error running ${cmd}: ${message}`);
      } finally {
        if (inflightControllers.get(cmd) === controller) {
          inflightControllers.delete(cmd);
        }
      }
    });
  });

  // Initial sync
  syncTabs(false);
  syncCliDrawer();
  syncCliPreview();
})();
