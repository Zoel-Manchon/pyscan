// Sweep: find the hosts on a network and what they offer. What a sweep finds
// joins the inventory, which has a display of its own.

import { get, on, post, query } from "../api.js";
import { count, dateTime, empty, field, h, plural, problem, replace, toast } from "../dom.js";
import { invalid, meter, numberOrNull, resultsTable, runPicker, techniqueOptions, transmit } from "../transmit.js";

const DEFAULT_PORTS = "21,22,23,80,102,443,502,2404,3389,8080,20000,44818";

export default {
  id: "sweep",
  title: "Sweep",
  needs: "transmit", // left off the bar for roles without it
  mount(root, { params, navigate }) {
    const view = { runs: [], run: null, techniques: [] };
    const offs = [];

    const runState = h("div", { class: "display-actions", "aria-live": "polite" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Sweep"),
        h("p", {}, "Find the hosts on a network and the services they offer. What a sweep finds joins the inventory.")),
      runState));

    // -- the form ------------------------------------------------------------------
    const network = h("input", { id: "sweep-network", placeholder: "e.g. 10.10.30.0/24", autocomplete: "off", spellcheck: "false",
      value: params.get("network") ?? "" });
    const ports = h("input", { id: "sweep-ports", class: "mono", value: DEFAULT_PORTS, autocomplete: "off", spellcheck: "false" });
    const technique = h("select", { id: "sweep-technique" });
    const describe = h("p", { class: "hint" });
    const discovery = h("input", { type: "checkbox", checked: true });
    const rate = h("input", { id: "sweep-rate", type: "number", min: "1", placeholder: "no limit", class: "count-input" });
    const timeout = h("input", { id: "sweep-timeout", type: "number", min: "0.05", max: "30", step: "0.1", value: "1", class: "count-input" });
    const retries = h("input", { id: "sweep-retries", type: "number", min: "0", max: "5", value: "0", class: "count-input" });
    const start = h("button", { type: "button", class: "primary" }, "Sweep");

    technique.addEventListener("change", () => {
      describe.textContent = view.techniques.find((t) => t.name === technique.value)?.description ?? "";
    });

    const results = h("section", { class: "plate", "aria-labelledby": "sweep-results" });
    const earlier = h("div");

    root.append(
      h("div", { class: "grid-main-side" },
        h("div", { class: "stack" },
          h("section", { class: "plate", "aria-labelledby": "sweep-what" },
            h("div", { class: "plate-head" }, h("h3", { id: "sweep-what" }, "What to sweep")),
            h("div", { class: "row top" },
              h("div", { class: "spacer" }, field("Network", network, "A CIDR block or a single address; at most a /16")),
              h("div", { class: "spacer" }, field("Ports", ports, "The OT ports 102, 502, 2404, 20000 and 44818 are in the default list"))),
            h("div", { class: "row spaced" },
              field("Technique", technique), field("Probes a second", rate), field("Timeout (s)", timeout), field("Retries", retries),
              h("label", { class: "check" }, discovery, "Find live hosts first")),
            describe,
            h("div", { class: "row spaced" }, start,
              h("span", { class: "hint" }, "You confirm how many addresses are probed, and on which ports, before anything is sent."))),
          results),
        h("section", { class: "plate", "aria-labelledby": "sweep-earlier" },
          h("div", { class: "plate-head" }, h("h3", { id: "sweep-earlier" }, "Earlier sweeps")), earlier)),
    );

    // -- starting --------------------------------------------------------------------
    start.addEventListener("click", async () => {
      for (const input of [network, rate]) input.removeAttribute("aria-invalid");
      if (!network.value.trim()) return invalid(network, "Name the network to sweep, e.g. 10.10.30.0/24.");
      const maxRate = numberOrNull(rate);
      if (Number.isNaN(maxRate) || (maxRate !== null && maxRate <= 0)) return invalid(rate, "The rate is a number of probes a second, or blank for no limit.");
      start.disabled = true;
      try {
        const run = await transmit("/sweeps", {
          network: network.value.trim(),
          ports: ports.value.trim() || DEFAULT_PORTS,
          technique: technique.value,
          discovery: discovery.checked,
          max_rate: maxRate,
          timeout: Number(timeout.value) || 1,
          retries: Number(retries.value) || 0,
        });
        if (run) {
          view.run = run;
          drawRun();
          await loadRuns();
          await showResults(run);
        }
      } catch (error) {
        problem(error);
      } finally {
        start.disabled = Boolean(view.run?.running);
      }
      return true;
    });

    // -- the run -----------------------------------------------------------------------
    function drawRun(progress) {
      const run = view.run;
      if (!run?.running) {
        replace(runState);
        start.disabled = false;
        return;
      }
      start.disabled = true;
      const p = { candidates: run.params.candidates, checked: 0, up: 0, probes: 0, ...(progress ?? {}) };
      const probing = !run.params.discovery || p.checked >= p.candidates;
      const total = probing ? Math.max(1, (run.params.discovery ? p.up : p.candidates) * run.params.port_count) : p.candidates;
      const done = probing ? p.probes : p.checked;
      const words = probing
        ? `Probing ${run.params.network}: ${count(p.probes)} of ${plural(total, "probe")}`
        : `Finding hosts on ${run.params.network}: ${count(p.checked)} of ${count(p.candidates)}, ${count(p.up)} up`;
      const stop = h("button", { type: "button", onclick: async () => {
        stop.disabled = true;
        await post(`/runs/${run.id}/stop`).catch(problem);
      } }, "Stop");
      replace(runState, h("div", { class: "progress-text" }, h("span", {}, words), meter(done, total)), stop);
    }

    async function showResults(run) {
      view.run = run;
      drawRun();
      drawEarlier();
      if (!run) {
        replace(results, h("h3", { id: "sweep-results", class: "visually-hidden" }, "Results"),
          empty("No sweep yet", "The hosts that answer, and their open ports, appear here and join the inventory."));
        return;
      }
      const head = h("div", { class: "plate-head" },
        h("div", {}, h("h3", { id: "sweep-results" }, `${run.params.network}, ${run.params.technique}`),
          h("span", { class: "muted" }, `Run ${run.id}, ${dateTime(run.started_at)} UTC, ${plural(run.params.port_count, "port")}`)),
        h("button", { type: "button", class: "quiet", onclick: () => navigate("inventory") }, "Open the inventory"));
      if (run.running) {
        replace(results, head, h("p", { class: "muted" }, "Running. The hosts that answer appear when it finishes."));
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
      const s = run.summary ?? {};
      const hosts = new Set(rows.map((r) => r.host)).size;
      replace(results, head,
        h("p", {}, run.status === "cancelled" ? "Stopped before the end. " : "",
          run.params.discovery
            ? `${plural(s.up ?? 0, "host")} up of ${plural(s.candidates ?? run.params.candidates, "address", "addresses")}; `
            : `${plural(s.candidates ?? run.params.candidates, "address", "addresses")} probed without discovery; `,
          `${plural(s.open ?? 0, "open port")} on ${plural(hosts, "host")}.`),
        rows.length ? resultsTable(rows, { hosts: true }) : empty("No open port", "Nothing answered on the ports asked for."));
    }

    function drawEarlier() {
      replace(earlier, runPicker(view.runs, view.run?.id, (run) => showResults(run),
        (run) => `${run.params.network} (${run.params.technique})`));
    }

    async function loadRuns() {
      try {
        view.runs = await get(`/runs${query({ kind: "sweep", limit: 20 })}`);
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
      describe.textContent = view.techniques.find((t) => t.name === "tcp-connect")?.description ?? "";
      await loadRuns();
      const wanted = params.get("run") ? Number(params.get("run")) : null;
      const run = wanted ? await get(`/runs/${wanted}`).catch(() => null) : view.runs[0] ?? null;
      await showResults(run);
    }

    offs.push(
      on("run.progress", (progress) => {
        if (progress.kind === "sweep" && view.run && progress.id === view.run.id) drawRun(progress);
      }),
      on("run", async (event) => {
        if (event.kind !== "sweep") return;
        await loadRuns();
        if (view.run && event.id === view.run.id && event.status !== "running") {
          const run = await get(`/runs/${event.id}`).catch(() => null);
          if (run) await showResults(run);
          if (event.status === "failed") toast(`The sweep failed: ${event.error}`, "problem");
        }
      }),
      on("resync", load),
    );

    load();
    return () => offs.forEach((off) => off());
  },
};
