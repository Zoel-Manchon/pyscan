// Scan: one host, its ports, and what answers on them. Ranges go to Sweep.

import { get, on, post, query } from "../api.js";
import { count, dateTime, empty, field, h, plural, problem, replace, segmented, toast } from "../dom.js";
import { invalid, meter, numberOrNull, resultsTable, runPicker, techniqueOptions, transmit } from "../transmit.js";

export default {
  id: "scan",
  title: "Scan",
  needs: "transmit", // left off the bar for roles without it
  mount(root, { params }) {
    const view = { runs: [], run: null, mode: "list", techniques: [] };
    const offs = [];

    const runState = h("div", { class: "display-actions", "aria-live": "polite" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Scan"),
        h("p", {}, "Probe the ports of one host and identify what answers on them. For a range of addresses, use Sweep.")),
      runState));

    // -- the form ------------------------------------------------------------------
    const target = h("input", { id: "scan-target", placeholder: "an address or a host name", autocomplete: "off", spellcheck: "false",
      value: params.get("target") ?? "" });
    const ports = h("input", { id: "scan-ports", class: "mono", value: "1-1024", autocomplete: "off", spellcheck: "false" });
    const top = h("input", { id: "scan-top", type: "number", min: "1", max: "65535", value: "100", class: "count-input" });
    const portsField = field("Ports", ports, "e.g. 22,80,443 or 1-1024 or 502,2404,102");
    const topField = field("How many of the most common", top);
    topField.hidden = true;
    const portMode = segmented([["list", "Ports"], ["top", "Most common"]], "list", (key) => {
      view.mode = key;
      portsField.hidden = key !== "list";
      topField.hidden = key !== "top";
    }, "Which ports");
    const technique = h("select", { id: "scan-technique" });
    const describe = h("p", { class: "hint" });
    const rate = h("input", { id: "scan-rate", type: "number", min: "1", placeholder: "no limit", class: "count-input" });
    const timeout = h("input", { id: "scan-timeout", type: "number", min: "0.05", max: "30", step: "0.1", value: "1", class: "count-input" });
    const retries = h("input", { id: "scan-retries", type: "number", min: "0", max: "5", value: "0", class: "count-input" });
    const banners = h("input", { type: "checkbox", checked: true });
    const start = h("button", { type: "button", class: "primary" }, "Scan");

    const showDescription = () => {
      const chosen = view.techniques.find((t) => t.name === technique.value);
      describe.textContent = chosen?.description ?? "";
    };

    const results = h("section", { class: "plate", "aria-labelledby": "scan-results" });
    const earlier = h("div");
    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "scan-what" },
          h("div", { class: "plate-head" }, h("h3", { id: "scan-what" }, "What to scan"), portMode),
          h("div", { class: "row top" }, h("div", { class: "spacer" }, field("Target", target)), portsField, topField),
          h("div", { class: "row spaced" },
            field("Technique", technique), field("Probes a second", rate), field("Timeout (s)", timeout), field("Retries", retries),
            h("label", { class: "check" }, banners, "Read banners")),
          describe,
          h("div", { class: "row spaced" }, start,
            h("span", { class: "hint" }, "You confirm what is sent, and to whom, before anything leaves this computer."))),
        results),
      h("section", { class: "plate", "aria-labelledby": "scan-earlier" },
        h("div", { class: "plate-head" }, h("h3", { id: "scan-earlier" }, "Earlier scans")), earlier)));

    technique.addEventListener("change", showDescription);

    // -- starting --------------------------------------------------------------------
    start.addEventListener("click", async () => {
      for (const input of [target, ports, top, rate, timeout, retries]) input.removeAttribute("aria-invalid");
      if (!target.value.trim()) return invalid(target, "Name the host to scan.");
      const maxRate = numberOrNull(rate);
      if (Number.isNaN(maxRate) || (maxRate !== null && maxRate <= 0)) return invalid(rate, "The rate is a number of probes a second, or blank for no limit.");
      const body = {
        target: target.value.trim(),
        technique: technique.value,
        max_rate: maxRate,
        timeout: Number(timeout.value) || 1,
        retries: Number(retries.value) || 0,
        banners: banners.checked,
      };
      if (view.mode === "top") body.top_ports = Number(top.value) || 100;
      else body.ports = ports.value.trim() || "1-1024";
      start.disabled = true;
      try {
        const run = await transmit("/scans", body);
        if (run) {
          view.run = run;
          drawRun();
          await loadRuns();
        }
      } catch (error) {
        problem(error);
      } finally {
        start.disabled = Boolean(view.run?.running);
      }
      return true;
    });

    // -- the run and its results ------------------------------------------------------
    function drawRun(progress) {
      const run = view.run;
      if (!run?.running) {
        replace(runState);
        start.disabled = false;
        return;
      }
      start.disabled = true;
      const done = progress?.done ?? run.summary?.done ?? 0;
      const total = progress?.total ?? run.params.port_count;
      const stop = h("button", { type: "button", onclick: async () => {
        stop.disabled = true;
        await post(`/runs/${run.id}/stop`).catch(problem);
      } }, "Stop");
      replace(runState,
        h("div", { class: "progress-text" }, h("span", {}, `Scanning ${run.params.target}: ${count(done)} of ${plural(total, "port")}`), meter(done, total)),
        stop);
    }

    async function showResults(run) {
      view.run = run;
      drawRun();
      drawEarlier();
      if (!run) {
        replace(results, h("h3", { id: "scan-results", class: "visually-hidden" }, "Results"),
          empty("No scan yet", "Results appear here: the ports that answered, the service, the product and its banner."));
        return;
      }
      const s = run.summary ?? {};
      const head = h("div", { class: "plate-head" },
        h("div", {}, h("h3", { id: "scan-results" }, `${run.params.target}, ${run.params.technique}`),
          h("span", { class: "muted" }, `Run ${run.id}, ${dateTime(run.started_at)} UTC, ports ${run.params.ports}`)));
      if (run.running) {
        replace(results, head, h("p", { class: "muted" }, "Running. The ports that answer appear when it finishes."));
        return;
      }
      if (run.status === "failed") {
        replace(results, head, h("p", { class: "error-text" }, run.error));
        return;
      }
      let rows = [];
      try {
        rows = await get(`/runs/${run.id}/results`);
      } catch (error) {
        problem(error);
      }
      const states = Object.entries(s.states ?? {}).map(([state, n]) => `${count(n)} ${state}`).join(", ");
      replace(results, head,
        h("p", {}, run.status === "cancelled" ? "Stopped before the end. " : "", `${plural(s.open ?? 0, "open port")}`,
          states ? h("span", { class: "muted" }, ` (${states})`) : null),
        rows.length ? resultsTable(rows) : empty("Nothing answered", "No port was open. A firewall may be dropping the probes: try more retries or a longer timeout."));
    }

    function drawEarlier() {
      replace(earlier, runPicker(view.runs, view.run?.id, (run) => showResults(run),
        (run) => `${run.params.target} (${run.params.technique})`));
    }

    async function loadRuns() {
      try {
        view.runs = await get(`/runs${query({ kind: "scan", limit: 20 })}`);
      } catch (error) {
        problem(error);
      }
      drawEarlier();
    }

    async function load() {
      try {
        view.techniques = await get("/techniques");
      } catch (error) {
        problem(error);
      }
      replace(technique, techniqueOptions(view.techniques));
      technique.value = "tcp-connect";
      showDescription();
      await loadRuns();
      const wanted = params.get("run") ? Number(params.get("run")) : null;
      const run = wanted ? await get(`/runs/${wanted}`).catch(() => null) : view.runs[0] ?? null;
      await showResults(run);
    }

    offs.push(
      on("run.progress", (progress) => {
        if (progress.kind === "scan" && view.run && progress.id === view.run.id) drawRun(progress);
      }),
      on("run", async (event) => {
        if (event.kind !== "scan") return;
        await loadRuns();
        if (view.run && event.id === view.run.id && event.status !== "running") {
          const run = await get(`/runs/${event.id}`).catch(() => null);
          if (run) await showResults(run);
          if (event.status === "failed") toast(`The scan failed: ${event.error}`, "problem");
        }
      }),
      on("resync", load),
    );

    load();
    return () => offs.forEach((off) => off());
  },
};
