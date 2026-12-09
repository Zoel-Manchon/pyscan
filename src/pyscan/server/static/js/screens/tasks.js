// Tasks: what someone has to do about an alarm or a vulnerability, who, and by when.
//
// A task moves open -> in progress -> done, or ends as an accepted risk, which
// only an administrator records, with the reason. Every change is a line on
// the task and an entry in the audit log. Titles, owners and notes are shown
// as text, never as markup: an alarm's summary came off the network.

import { get, on, patch, post } from "../api.js";
import { ago, confirm, dateTime, empty, field, h, plural, problem, replace, segmented, select, table, toast } from "../dom.js";

const STATE = { open: "Open", in_progress: "In progress", done: "Done", accepted_risk: "Accepted risk" };
const SOURCE = { alert: "Alarm", vulnerability: "Vulnerability", manual: "Other" };
const NOTE = { comment: "Comment", evidence: "Evidence", change: "Change", risk: "Risk accepted" };
const DAY = 86400;

const day = (ts) => (ts ? new Date(ts * 1000).toISOString().slice(0, 10) : "");
const fromDay = (text) => (text ? Date.parse(`${text}T23:59:59Z`) / 1000 : null);

export default {
  id: "tasks",
  title: "Tasks",
  mount(root, { params, navigate }) {
    const view = { tasks: [], filter: "working", selected: Number(params.get("task")) || null, figures: null };
    const offs = [];

    const figures = h("div", { class: "figures" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Tasks"),
        h("p", {}, "What has to be done about an alarm or a known vulnerability, who owns it and by when. Make one from an alarm in the monitor or a match in Vulnerabilities.")),
      figures));

    const list = h("div");
    const detail = h("div");
    const filter = segmented([["working", "Being worked"], ["done", "Done"], ["accepted_risk", "Accepted risks"], ["all", "All"]], view.filter, (key) => {
      view.filter = key;
      drawList();
    }, "Show tasks");
    const newTitle = h("input", { id: "task-title", maxlength: "200", placeholder: "Replace the HMI's default password", autocomplete: "off" });
    const make = h("button", { type: "button", class: "primary" }, "Make task");

    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "tasks-list" },
          h("div", { class: "plate-head" }, h("h3", { id: "tasks-list" }, "Tasks"), filter), list),
        h("section", { class: "plate", "aria-labelledby": "tasks-new", "data-needs": "configure" },
          h("div", { class: "plate-head" }, h("h3", { id: "tasks-new" }, "A task of your own")),
          h("div", { class: "row" }, h("label", { class: "field spacer" }, h("span", {}, "Title"), newTitle), make))),
      detail));

    function drawFigures() {
      const f = view.figures;
      if (!f) return;
      replace(figures,
        h("div", {}, h("span", { class: "figure" }, String(f.open)), h("span", { class: "label" }, "Being worked")),
        h("div", {}, h("span", { class: `figure ${f.overdue ? "error-text" : ""}` }, String(f.overdue)), h("span", { class: "label" }, "Overdue")),
        h("div", {}, h("span", { class: "figure" }, String(f.accepted)), h("span", { class: "label" }, "Accepted risks")));
    }

    const shown = () => view.tasks.filter((t) => view.filter === "all"
      || (view.filter === "working" ? t.state === "open" || t.state === "in_progress" : t.state === view.filter));

    function dueCell(t) {
      if (!t.due) return h("span", { class: "muted" }, "None");
      return h("span", { class: t.overdue ? "error-text" : "" }, t.overdue ? `${day(t.due)}, overdue` : day(t.due));
    }

    function drawList() {
      const rows = shown();
      if (!rows.length) {
        replace(list, empty(view.filter === "working" ? "Nothing to do" : "No task here",
          view.filter === "working" ? "Every task is done or its risk accepted. Make one from an alarm or a vulnerability." : null));
        return;
      }
      replace(list, table([
        { label: "Task", cell: (t) => h("span", {}, h("b", {}, `${t.id} `), t.title) },
        { label: "From", cell: (t) => SOURCE[t.source] ?? t.source },
        { label: "Owner", cell: (t) => t.owner ?? h("span", { class: "muted" }, "Nobody") },
        { label: "Due", cell: dueCell, class: "nowrap" },
        { label: "State", cell: (t) => STATE[t.state] ?? t.state },
      ], rows, { caption: "Tasks", selected: (t) => t.id === view.selected, onSelect: (t) => {
        view.selected = t.id;
        drawList();
        showDetail();
      } }));
    }

    async function load() {
      try {
        const data = await get("/tasks");
        view.tasks = data.tasks;
        view.figures = data;
      } catch (error) {
        problem(error);
        return;
      }
      drawFigures();
      drawList();
      showDetail();
    }

    async function change(task, body, done) {
      try {
        const after = await patch(`/tasks/${task.id}`, body);
        if (done) toast(done);
        return after;
      } catch (error) {
        problem(error);
        return null;
      }
    }

    async function acceptRisk(task) {
      const reason = h("textarea", { rows: "3", maxlength: "4000", "aria-label": "Why the risk is accepted" });
      const until = h("input", { type: "date", "aria-label": "Review by" });
      const yes = await confirm({
        title: `Accept the risk of task ${task.id}?`,
        body: [h("p", {}, "The task closes without the fix. The reason is recorded on the task and in the audit log, under your name."),
          field("Why", reason, "At least a sentence: what makes the risk acceptable"),
          field("Review by", until, "Optional: when someone should look again")],
        confirmLabel: "Accept the risk",
      });
      if (!yes) return;
      try {
        await post(`/tasks/${task.id}/accept-risk`, { reason: reason.value, until: fromDay(until.value) });
        toast(`Task ${task.id} is an accepted risk.`);
      } catch (error) {
        problem(error);
      }
    }

    async function showDetail() {
      if (!view.selected) {
        replace(detail, h("section", { class: "plate" }, empty("Choose a task", "Its owner, due date, comments, evidence and every change.")));
        return;
      }
      let task;
      try {
        task = await get(`/tasks/${view.selected}`);
      } catch (error) {
        replace(detail, h("section", { class: "plate" }, h("p", { class: "error-text" }, error.message)));
        return;
      }
      const working = task.state === "open" || task.state === "in_progress";
      const owner = h("input", { value: task.owner ?? "", maxlength: "64", "aria-label": "Owner", autocomplete: "off" });
      const due = h("input", { type: "date", value: day(task.due), "aria-label": "Due" });
      const state = select(Object.entries(STATE).filter(([key]) => key !== "accepted_risk" || task.state === key), task.state, { "aria-label": "State", disabled: task.state === "accepted_risk" });
      const save = h("button", { type: "button" }, "Save");
      save.addEventListener("click", async () => {
        const body = { owner: owner.value, due: fromDay(due.value) };
        if (state.value !== task.state) body.state = state.value;
        if (await change(task, body, `Saved task ${task.id}.`)) load();
      });
      const kind = select([["comment", "Comment"], ["evidence", "Evidence"]], "comment", { "aria-label": "Kind of note" });
      const text = h("textarea", { rows: "2", maxlength: "4000", "aria-label": "Note", placeholder: "What was done, or where the proof is" });
      const add = h("button", { type: "button" }, "Add");
      add.addEventListener("click", async () => {
        if (!text.value.trim()) return;
        try {
          await post(`/tasks/${task.id}/notes`, { kind: kind.value, text: text.value });
          load();
        } catch (error) {
          problem(error);
        }
      });
      const reopen = task.state === "accepted_risk"
        ? h("button", { type: "button", "data-needs": "manage", onclick: async () => { if (await change(task, { state: "open" }, `Reopened task ${task.id}.`)) load(); } }, "Reopen")
        : task.state === "done"
          ? h("button", { type: "button", "data-needs": "configure", onclick: async () => { if (await change(task, { state: "open" }, `Reopened task ${task.id}.`)) load(); } }, "Reopen")
          : null;
      replace(detail, h("section", { class: "plate", "aria-labelledby": "task-detail" },
        h("div", { class: "plate-head" }, h("h3", { id: "task-detail" }, `Task ${task.id}`), h("span", { class: "tag" }, STATE[task.state])),
        h("p", {}, task.title),
        h("dl", { class: "facts" },
          h("dt", {}, "From"), h("dd", {}, task.source === "manual" ? "Made by hand" : `${SOURCE[task.source]} ${task.source_ref}`),
          task.address ? [h("dt", {}, "Device"), h("dd", {}, h("button", { type: "button", class: "small quiet", onclick: () => navigate("inventory", { address: task.address }) }, task.address))] : null,
          h("dt", {}, "Made"), h("dd", {}, `${dateTime(task.created_at)} UTC by ${task.created_by}`),
          task.closed_at ? [h("dt", {}, "Closed"), h("dd", {}, `${dateTime(task.closed_at)} UTC by ${task.closed_by}`)] : null,
          h("dt", {}, "Changed"), h("dd", {}, ago(task.updated_at))),
        h("div", { class: "row spaced", "data-needs": "configure" }, field("Owner", owner), field("Due", due), field("State", state), save),
        h("div", { class: "row spaced" },
          working ? h("button", { type: "button", "data-needs": "manage", onclick: async () => { await acceptRisk(task); load(); } }, "Accept the risk") : null,
          reopen),
        h("h4", {}, plural(task.notes.length, "entry", "entries")),
        task.notes.length
          ? h("ol", { class: "task-notes" }, task.notes.map((n) => h("li", { class: `task-note ${n.kind}` },
            h("div", { class: "hint" }, `${dateTime(n.at)} UTC, ${n.principal}, ${NOTE[n.kind] ?? n.kind}`), h("div", {}, n.text))))
          : h("p", { class: "muted" }, "Nothing yet."),
        h("div", { class: "stack spaced", "data-needs": "configure" }, h("div", { class: "row" }, kind), text, h("div", { class: "row" }, add))));
    }

    make.addEventListener("click", async () => {
      const title = newTitle.value.trim();
      if (!title) {
        newTitle.focus();
        return;
      }
      try {
        const task = await post("/tasks", { source: "manual", title, due: Date.now() / 1000 + 14 * DAY });
        newTitle.value = "";
        view.selected = task.id;
        toast(`Made task ${task.id}.`);
        load();
      } catch (error) {
        problem(error);
      }
    });

    offs.push(on("tasks", load), on("resync", load));
    load();
    return () => offs.forEach((off) => off());
  },
};
