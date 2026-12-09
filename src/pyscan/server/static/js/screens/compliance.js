// Compliance: what pyscan measured, set against IEC 62443-3-3 and NIS2 Article 21.
//
// Three words only. Covered: current evidence that passes the check written
// beside it. Partial: some evidence, or a requirement larger than a network
// monitor can see. Not measured: nothing to say, and never counted as covered.
// Exports are Markdown and a page made to print; the audit log records each.

import { get, on } from "../api.js";
import { download } from "../download.js";
import { dateTime, h, problem, replace, segmented } from "../dom.js";

const FRAMEWORKS = [["iec62443", "IEC 62443-3-3"], ["nis2", "NIS2 Article 21"]];
const STATUS = { covered: "Covered", partial: "Partial", not_measured: "Not measured" };
const MARK = { covered: "●", partial: "◐", not_measured: "○" };

export default {
  id: "compliance",
  title: "Compliance",
  mount(root) {
    const view = { framework: "iec62443", report: null };
    const offs = [];
    const summary = h("div", { class: "figures" });
    const body = h("div");
    const made = h("p", { class: "hint" });
    const md = h("button", { type: "button" }, "Download Markdown");
    const page = h("button", { type: "button" }, "Download a page to print");

    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Compliance"),
        h("p", {}, "What pyscan measured, requirement by requirement. This is evidence for an assessment, not the assessment: a requirement pyscan cannot see is marked not measured, however clean the rest is.")),
      summary));
    root.append(h("section", { class: "plate", "aria-labelledby": "compliance-head" },
      h("div", { class: "plate-head" },
        h("h3", { id: "compliance-head", class: "visually-hidden" }, "Requirements"),
        segmented(FRAMEWORKS, view.framework, (key) => {
          view.framework = key;
          load();
        }, "Framework"),
        h("div", { class: "row" }, md, page)),
      made, body));

    function draw() {
      const r = view.report;
      replace(summary, ["covered", "partial", "not_measured"].map((key) =>
        h("div", {}, h("span", { class: `figure compliance-${key}` }, `${MARK[key]} ${r.totals[key]}`), h("span", { class: "label" }, STATUS[key]))));
      made.textContent = `${r.name}: ${r.subtitle}. Measured ${dateTime(r.made_at)} UTC, across ${r.sites.join(", ")}.`;
      replace(body, h("div", { class: "table-wrap" }, h("table", { class: "compliance" },
        h("caption", { class: "visually-hidden" }, `${r.name} requirements`),
        h("thead", {}, h("tr", {}, ["Requirement", "Status", "Evidence", "What is missing"].map((label) => h("th", { scope: "col" }, label)))),
        h("tbody", {}, r.requirements.map((req) => h("tr", {},
          h("th", { scope: "row" }, h("b", {}, req.ref), h("div", {}, req.title)),
          h("td", { class: `nowrap compliance-${req.status}` }, `${MARK[req.status]} ${STATUS[req.status]}`),
          h("td", {}, req.evidence.length ? h("ul", { class: "plain" }, req.evidence.map((e) => h("li", {}, e))) : h("span", { class: "muted" }, "None")),
          h("td", { class: "hint" }, req.gap)))))));
    }

    async function load() {
      try {
        view.report = await get(`/compliance/${view.framework}`);
      } catch (error) {
        problem(error);
        return;
      }
      draw();
    }

    const stamp = () => new Date().toISOString().slice(0, 10).replaceAll("-", "");
    md.addEventListener("click", () => download(`/compliance/${view.framework}/export?format=md`, `pyscan-${view.framework}-${stamp()}.md`));
    page.addEventListener("click", () => download(`/compliance/${view.framework}/export?format=html`, `pyscan-${view.framework}-${stamp()}.html`));

    offs.push(on("tasks", load), on("resync", load));
    load();
    return () => offs.forEach((off) => off());
  },
};
