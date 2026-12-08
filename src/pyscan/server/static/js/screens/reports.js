// Reports: the incident report written from a monitor run, read here, and
// saved or downloaded as Markdown to edit and file.

import { get, on, post, query, request, whenBridge } from "../api.js";
import { bytes, dateTime, empty, h, plural, problem, replace, toast } from "../dom.js";
import { renderMarkdown } from "../markdown.js";

const MONITOR_KINDS = ["replay", "watch"];

function runLabel(run) {
  const what = run.kind === "replay" ? `Replay of ${run.params.capture}` : `Watch on ${run.params.iface || "the default interface"}`;
  return `${what}, ${plural(run.summary?.alerts ?? 0, "alarm")}`;
}

export default {
  id: "reports",
  title: "Reports",
  mount(root, { params }) {
    const view = { reports: [], runs: [], report: null, mode: null };
    const offs = [];

    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Incident reports"),
        h("p", {}, "Written from a monitor run: the alarms, the ATT&CK mapping, the timeline with your notes, and the containment steps. Markdown, to edit and file."))));

    const viewer = h("section", { class: "plate", "aria-label": "Report" });
    const runSelect = h("select", { id: "report-run" });
    const write = h("button", { type: "button", class: "primary" }, "Write the report");
    const written = h("div");

    root.append(h("div", { class: "grid-main-side" },
      viewer,
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "report-new", "data-needs": "operate" },
          h("div", { class: "plate-head" }, h("h3", { id: "report-new" }, "Write one")),
          h("div", { class: "stack" },
            h("label", { class: "field" }, h("span", {}, "From the monitor run"), runSelect),
            h("div", { class: "row" }, write))),
        h("section", { class: "plate", "aria-labelledby": "report-list" },
          h("div", { class: "plate-head" }, h("h3", { id: "report-list" }, "Written")), written))));

    // -- the viewer -------------------------------------------------------------------
    async function save(report) {
      const native = view.mode === "desktop" ? await whenBridge() : null;
      if (native) {
        try {
          const path = await native.save_report(report.id);
          if (path) toast(`Saved to ${path}.`);
        } catch (error) {
          problem(error);
        }
        return;
      }
      try {
        const response = await request("GET", `/reports/${report.id}/download`, undefined, { raw: true });
        const url = URL.createObjectURL(await response.blob());
        const link = h("a", { href: url, download: `pyscan-report-${report.id}.md`, hidden: true });
        document.body.append(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      } catch (error) {
        problem(error);
      }
    }

    async function copy(report) {
      try {
        await navigator.clipboard.writeText(report.body);
        toast("Copied the Markdown.");
      } catch {
        toast("This window may not use the clipboard: save the file instead.", "problem");
      }
    }

    function drawViewer() {
      const report = view.report;
      if (!report) {
        replace(viewer,
          empty(view.runs.length ? "No report chosen" : "No monitor run yet",
            view.runs.length
              ? "Write one from a monitor run, or choose one already written."
              : "Replay a capture or watch an interface in the monitor first; the report is written from that run."));
        return;
      }
      replace(viewer,
        // The report's own first heading is its title; the head carries who wrote it, and when.
        h("div", { class: "plate-head" },
          h("span", { class: "muted" }, `Written ${dateTime(report.created_at)} UTC by ${report.author}, from run ${report.run_id}`),
          h("div", { class: "display-actions" },
            h("button", { type: "button", onclick: () => copy(report) }, "Copy Markdown"),
            h("button", { type: "button", class: "primary", onclick: () => save(report) },
              view.mode === "desktop" ? "Save as" : "Download"))),
        renderMarkdown(report.body));
    }

    async function open(id) {
      try {
        view.report = await get(`/reports/${id}`);
      } catch (error) {
        problem(error);
        view.report = null;
      }
      drawViewer();
      drawWritten();
    }

    // -- the lists ---------------------------------------------------------------------
    function drawWritten() {
      if (!view.reports.length) {
        replace(written, h("p", { class: "muted" }, "None yet."));
        return;
      }
      replace(written, h("ul", { class: "pick-list" },
        view.reports.map((r) => h("li", {},
          h("button", { type: "button", "aria-current": r.id === view.report?.id ? "true" : undefined, onclick: () => open(r.id) },
            h("span", { class: "pick-name" }, r.title),
            h("span", { class: "pick-meta" }, `Run ${r.run_id}, ${dateTime(r.created_at)}, ${bytes(r.size)}`))))));
    }

    function drawRuns(wanted) {
      const finished = view.runs.filter((r) => !r.running);
      replace(runSelect, finished.length
        ? finished.map((r) => h("option", { value: r.id, selected: r.id === wanted }, `Run ${r.id}: ${runLabel(r)}`))
        : h("option", { value: "" }, "No finished monitor run"));
      write.disabled = !finished.length;
    }

    write.addEventListener("click", async () => {
      if (!runSelect.value) return;
      write.disabled = true;
      try {
        const report = await post("/reports", { run_id: Number(runSelect.value) });
        toast(`Wrote ${report.title}.`);
        await loadReports();
        await open(report.id);
      } catch (error) {
        problem(error);
      } finally {
        write.disabled = false;
      }
    });

    async function loadReports() {
      try {
        view.reports = await get("/reports");
      } catch (error) {
        problem(error);
      }
      drawWritten();
    }

    async function load() {
      try {
        const [status, ...runs] = await Promise.all([get("/status"), ...MONITOR_KINDS.map((kind) => get(`/runs${query({ kind, limit: 50 })}`))]);
        view.mode = status.mode;
        view.runs = runs.flat().sort((a, b) => b.id - a.id);
      } catch (error) {
        problem(error);
      }
      drawRuns(params.get("run") ? Number(params.get("run")) : view.runs.find((r) => !r.running)?.id);
      await loadReports();
      const wanted = params.get("report") ? Number(params.get("report")) : view.reports[0]?.id;
      if (wanted) await open(wanted);
      else drawViewer();
    }

    offs.push(
      on("report", loadReports),
      on("run", (event) => {
        if (MONITOR_KINDS.includes(event.kind) && event.status !== "running") load();
      }),
      on("resync", load),
    );

    load();
    return () => offs.forEach((off) => off());
  },
};
