// The OT monitor: the command centre. Where the traffic comes from, who is
// allowed to drive the process, the alarm list with its lifecycle, the
// sources the alarms name, and the timeline that becomes the report.

import { createTask } from "../tasks.js";
import { get, on, post, query } from "../api.js";
import {
  PRIORITIES, WORD, clock, count, dateTime, empty, field, h, plural, problem, replace, segmented, select,
  severityBadge, severityText, toast,
} from "../dom.js";
import { acceptDeviation, acceptedText, kindTag, route } from "../deviations.js";
import { siteLabel } from "../sites.js";

const PAGE = 100;
const MAX_SHOWN = 600; // alarms kept on screen; older ones are a "Show older" away
const STATES = [["open", "Open"], ["new", "New"], ["acknowledged", "Acknowledged"], ["closed", "Closed"], ["all", "All"]];
const SPEEDS = [["0", "As fast as possible"], ["1", "At capture speed"], ["10", "Ten times capture speed"]];
const KINDS = [["", "Every kind"], ["rule", "Rules"], ["deviation", "Baseline deviations"], ["asset", "Inventory changes"], ["sensor", "Sensor health"]];

function statesFor(filter) {
  if (filter === "open") return ["new", "acknowledged"];
  if (filter === "all") return [];
  return [filter];
}

export default {
  id: "monitor",
  title: "Monitor",
  mount(root, { params, navigate }) {
    const view = {
      filter: params.get("state") ?? "open",
      severity: params.get("severity") ?? "",
      category: params.get("category") ?? "",
      site: params.get("site") ?? "", // "" is every site
      sites: [],
      runId: params.get("run") ? Number(params.get("run")) : null,
      run: null,
      oldest: null,
      shown: new Map(),
      source: "replay",
    };
    const offs = [];

    // -- head -----------------------------------------------------------------
    const runState = h("div", { class: "display-actions", "aria-live": "polite" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "OT monitor"),
        h("p", {}, "Raises an alarm when anything but the HMI writes to, or commands, a protected Modbus, IEC-104, S7comm, DNP3 or EtherNet/IP device; with a learned baseline, also on whatever departs from it.")),
      runState));

    // -- source and baseline ----------------------------------------------------
    const hmi = h("input", { id: "hmi", placeholder: "the station allowed to write, e.g. 10.10.30.10", autocomplete: "off" });
    const plcs = h("input", { id: "plcs", placeholder: "blank protects every OT device", autocomplete: "off" });
    const floor = select(PRIORITIES.map((p) => [p.toLowerCase(), `${WORD[p]} and above`]), "medium", { id: "floor" });
    const captureSelect = h("select", { id: "capture" });
    const speed = select(SPEEDS, "0", { id: "speed" });
    const iface = h("select", { id: "iface" });
    const bpf = h("input", { id: "bpf", class: "mono", placeholder: "blank: the OT ports (rust back end)", autocomplete: "off", spellcheck: "false" });
    const backend = select([["auto", "Automatic"], ["rust", "rust"], ["scapy", "scapy"], ["af_packet", "af_packet"]], "auto", { id: "backend" });
    const start = h("button", { type: "button", class: "primary", "data-needs": "operate" }, "Start replay");
    const learnedBox = h("input", { type: "checkbox", id: "learned", checked: true });
    const learnedWord = h("span", {}, "Watch for deviations from the learned baseline");

    const replayFields = h("div", { class: "row" },
      field("Capture", captureSelect), field("Speed", speed));
    const watchFields = h("div", { class: "row", hidden: true },
      field("Interface", iface), field("Kernel filter (BPF)", bpf), field("Back end", backend));

    const sourceSwitch = segmented([["replay", "Replay a capture"], ["watch", "Watch an interface"]], "replay", (key) => {
      view.source = key;
      replayFields.hidden = key !== "replay";
      watchFields.hidden = key !== "watch";
      start.textContent = key === "replay" ? "Start replay" : "Start watching";
    }, "Traffic source");

    const controls = h("section", { class: "plate", "aria-labelledby": "monitor-source", "data-needs": "operate" },
      h("div", { class: "plate-head" }, h("h3", { id: "monitor-source" }, "Traffic and baseline"), sourceSwitch),
      h("div", { class: "grid-2" },
        h("div", { class: "stack" }, replayFields, watchFields),
        h("div", { class: "stack" },
          h("div", { class: "row" },
            field("Legitimate HMI", hmi), field("Protected PLCs and RTUs", plcs), field("Show", floor)),
          h("label", { class: "check" }, learnedBox, learnedWord))),
      h("div", { class: "row spaced" }, start,
        h("span", { class: "hint" }, "Changing the baseline applies to the next run; alarms already raised keep their priority.")));
    root.append(controls);

    // -- the floor: alarms, hostile sources, timeline ---------------------------
    const list = h("div", { class: "alarms", role: "list", "aria-label": "Alarms" });
    const more = h("button", { type: "button", class: "quiet", hidden: true }, "Show older alarms");
    const tally = h("span", { class: "muted" });
    const ackAll = h("button", { type: "button", class: "small", "data-needs": "operate" });
    // The button says what it will touch: every new alarm, or the new ones of the priority shown.
    const drawAckAll = () => {
      const which = view.severity ? `new ${WORD[view.severity].toLowerCase()}` : "all new";
      ackAll.textContent = `Acknowledge ${which}${view.site ? ` at ${view.site}` : ""}`;
    };
    drawAckAll();
    const priority = select([["", "Every priority"], ...PRIORITIES.map((p) => [p, WORD[p]])], view.severity, { "aria-label": "Priority" });
    const kind = select(KINDS, view.category, { "aria-label": "Kind of alarm" });
    // Shown once sensors report from more than one site.
    const siteFilter = h("select", { "aria-label": "Site", hidden: true });
    const stateSwitch = segmented(STATES, view.filter, (key) => {
      view.filter = key;
      reload();
    }, "Alarm state");

    const hostile = h("div");
    const noteText = h("input", { placeholder: "What did you see or do? Enter adds it", "aria-label": "Timeline note", maxlength: "4000", "data-needs": "operate" });
    const noteButton = h("button", { type: "button", class: "small", "data-needs": "operate" }, "Add to timeline");
    const timeline = h("ol", { class: "timeline", "aria-label": "Timeline" });

    root.append(h("div", { class: "grid-main-side spaced" },
      h("section", { class: "plate", "aria-labelledby": "monitor-alarms" },
        h("div", { class: "plate-head" }, h("h3", { id: "monitor-alarms" }, "Alarms"), tally),
        h("div", { class: "list-tools" }, stateSwitch, priority, kind, siteFilter, h("span", { class: "spacer" }), ackAll),
        list, more),
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "monitor-hostile" },
          h("div", { class: "plate-head" }, h("h3", { id: "monitor-hostile" }, "Alarm sources")), hostile),
        h("section", { class: "plate", "aria-labelledby": "monitor-timeline" },
          h("div", { class: "plate-head" }, h("h3", { id: "monitor-timeline" }, "Timeline"),
            h("button", { type: "button", class: "quiet", onclick: () => navigate("reports", view.run ? { run: view.run.id } : {}) }, "Write the report")),
          h("div", { class: "row" }, h("div", { class: "spacer" }, noteText), noteButton),
          timeline))));

    // -- alarms ----------------------------------------------------------------
    const matches = (alert) => {
      const states = statesFor(view.filter);
      return (!states.length || states.includes(alert.state)) && (!view.severity || alert.severity === view.severity)
        && (!view.category || alert.category === view.category) && (!view.site || alert.site === view.site);
    };

    function alarmItem(alert) {
      const item = h("div", { class: `alarm ${alert.state}`, role: "listitem", dataset: { id: alert.id } });
      const about = `alarm-${alert.id}-summary`; // what each button below acts on, for a screen reader
      const badge = severityBadge(alert.severity, alert.state);
      const actions = h("div", { class: "alarm-actions" });
      const notes = h("div", { class: "alarm-notes", hidden: true });
      const drawActions = (state) => {
        replace(actions,
          alert.category === "deviation" && state !== "closed"
            ? h("button", { type: "button", class: "small", "aria-describedby": about, "data-needs": "configure", title: "Add this to the learned baseline, as a new version", onclick: (event) => accept(event.currentTarget) }, "Accept")
            : null,
          state === "new" ? h("button", { type: "button", class: "small", "aria-describedby": about, "data-needs": "operate", onclick: () => move([alert.id], "acknowledged") }, "Acknowledge") : null,
          state !== "closed" ? h("button", { type: "button", class: "small", "aria-describedby": about, "data-needs": "operate", onclick: () => move([alert.id], "closed") }, "Close") : null,
          h("button", { type: "button", class: "small quiet", "aria-describedby": about, "data-needs": "configure", title: "Track what has to be done about this alarm, with an owner and a due date", onclick: (event) => createTask("alert", alert.id, navigate, event.currentTarget) }, "Create task"),
          h("button", { type: "button", class: "small quiet", "aria-describedby": about, "aria-expanded": "false", onclick: (event) => toggleNotes(event.currentTarget) },
            alert.note_count ? `Notes (${alert.note_count})` : "Add note"));
      };
      const accept = async (button) => {
        button.disabled = true;
        try {
          const done = await acceptDeviation(alert.id);
          if (done) toast(acceptedText(done));
        } catch (error) {
          problem(error);
        } finally {
          button.disabled = false;
        }
      };
      const toggleNotes = async (button) => {
        const opening = notes.hidden;
        notes.hidden = !opening;
        button.setAttribute("aria-expanded", String(opening));
        if (opening) await drawNotes();
      };
      const drawNotes = async () => {
        let full;
        try {
          full = await get(`/alerts/${alert.id}`);
        } catch (error) {
          problem(error);
          return;
        }
        const input = h("input", { placeholder: "Add a note to this alarm", "aria-label": `Note on alarm ${alert.id}`, maxlength: "4000" });
        const save = async () => {
          const text = input.value.trim();
          if (!text) return;
          try {
            await post(`/alerts/${alert.id}/notes`, { text });
            alert.note_count = (alert.note_count ?? 0) + 1;
            drawActions(item.dataset.state ?? alert.state);
            notes.hidden = false;
            await drawNotes();
          } catch (error) {
            problem(error);
          }
        };
        input.addEventListener("keydown", (event) => {
          if (event.key === "Enter") save();
        });
        replace(notes,
          full.notes.map((note) => h("div", { class: "alarm-note" }, `${dateTime(note.at)} ${note.author}: `, h("span", {}, note.text))),
          h("div", { class: "row", "data-needs": "operate" }, h("div", { class: "spacer" }, input), h("button", { type: "button", class: "small", onclick: save }, "Save note")));
        input.focus();
      };
      item.dataset.state = alert.state;
      item.update = (state) => {
        item.dataset.state = state;
        item.className = `alarm ${state}`;
        badge.className = `sev ${alert.severity} ${state}`;
        badge.title = `${WORD[alert.severity]} priority, ${state}`;
        drawActions(state);
      };
      drawActions(alert.state);
      item.append(
        badge,
        h("div", { class: "alarm-when" }, h("span", { class: "visually-hidden" }, "Raised at "), clock(alert.ts)),
        h("div", { class: "alarm-body" },
          h("div", {},
            h("span", { class: "alarm-route" }, route(alert)),
            h("span", { class: "proto-ot" }, alert.protocol), kindTag(alert), siteTag(alert)),
          h("div", { class: "alarm-summary", id: about }, alert.summary),
          alert.technique ? h("div", { class: "alarm-more" }, "ATT&CK ", h("b", {}, alert.technique)) : null,
          h("div", { class: "alarm-more" }, "Action ", h("b", {}, alert.action))),
        actions,
        notes,
      );
      return item;
    }

    // Which plant an alarm comes from, once there is more than one: this console's own need no tag.
    function siteTag(alert) {
      const local = view.sites.find((s) => s.local)?.name;
      if (view.sites.length < 2 || !alert.site || alert.site === local) return null;
      return h("span", { class: "tag site", title: `Raised by sensor ${alert.sensor ?? "?"} at site ${alert.site}` }, alert.site);
    }

    async function loadSites() {
      let sites;
      try {
        sites = await get("/sites");
      } catch (error) {
        problem(error);
        return;
      }
      view.sites = sites;
      const known = sites.some((s) => s.name === view.site);
      replace(siteFilter, h("option", { value: "", selected: !view.site }, "Every site"),
        sites.map((s) => h("option", { value: s.name, selected: s.name === view.site }, siteLabel(s))),
        view.site && !known ? h("option", { value: view.site, selected: true }, view.site) : null);
      siteFilter.hidden = sites.length < 2 && !view.site;
    }

    function drawTally() {
      tally.textContent = view.shown.size ? `${plural(view.shown.size, "alarm")} shown` : "";
    }

    function showEmpty() {
      if (view.shown.size) return;
      const what = { open: "No open alarms", new: "No new alarms", acknowledged: "No acknowledged alarms", closed: "No closed alarms", all: "No alarms yet" }[view.filter];
      replace(list, empty(what, view.filter === "all" || view.filter === "open"
        ? "Replay a capture or watch an interface; what the rules raise appears here, newest first."
        : "Choose another state above to see the rest."));
    }

    async function loadPage(before) {
      const rows = await get(`/alerts${query({ state: statesFor(view.filter), severity: view.severity || undefined, category: view.category || undefined, site: view.site || undefined, before, limit: PAGE })}`);
      if (!before) {
        // Alarms that arrived live while this page was on its way are newer
        // than it: they stay, on top. Dropping them here would leave them
        // counted as shown but drawn nowhere.
        const fetched = new Set(rows.map((row) => row.id));
        const live = [...view.shown.entries()].filter(([id]) => !fetched.has(id)).sort(([a], [b]) => b - a);
        view.shown = new Map(live);
        replace(list, live.map(([, item]) => item));
      }
      for (const row of rows) {
        if (view.shown.has(row.id)) continue;
        const item = alarmItem(row);
        view.shown.set(row.id, item);
        list.append(item);
        view.oldest = row.id;
      }
      more.hidden = rows.length < PAGE;
      showEmpty();
      drawTally();
    }

    async function reload() {
      view.shown.clear();
      view.oldest = null;
      try {
        await loadPage();
      } catch (error) {
        problem(error);
      }
    }

    async function move(ids, state) {
      try {
        const { moved } = await post("/alerts/state", { ids, state });
        if (!moved.length) toast("Nothing to change: those alarms had already moved on.");
        applyState(moved, state);
      } catch (error) {
        problem(error);
      }
    }

    function applyState(ids, state) {
      for (const id of ids) {
        const item = view.shown.get(id);
        if (!item) continue;
        if (!statesFor(view.filter).length || statesFor(view.filter).includes(state)) item.update(state);
        else {
          item.remove();
          view.shown.delete(id);
        }
      }
      showEmpty();
      drawTally();
    }

    function addLive(alert) {
      if (!matches(alert) || view.shown.has(alert.id)) return;
      if (!view.shown.size) replace(list);
      const item = alarmItem(alert);
      view.shown.set(alert.id, item);
      list.prepend(item);
      while (view.shown.size > MAX_SHOWN) {
        const last = list.lastElementChild;
        if (!last) break;
        view.shown.delete(Number(last.dataset.id));
        last.remove();
        more.hidden = false;
      }
      drawTally();
    }

    more.addEventListener("click", () => loadPage(view.oldest).catch(problem));
    priority.addEventListener("change", () => {
      view.severity = priority.value;
      drawAckAll();
      reload();
    });
    kind.addEventListener("change", () => {
      view.category = kind.value;
      reload();
    });
    siteFilter.addEventListener("change", () => {
      view.site = siteFilter.value;
      drawAckAll();
      reload();
    });
    ackAll.addEventListener("click", async () => {
      const label = view.severity ? `every new ${WORD[view.severity].toLowerCase()} alarm` : "every new alarm";
      try {
        const { moved } = await post("/alerts/acknowledge-all", { severity: view.severity || null, site: view.site || null });
        toast(moved.length ? `Acknowledged ${plural(moved.length, "alarm")}.` : `There was no ${label.replace("every ", "")} to acknowledge.`);
        applyState(moved, "acknowledged");
      } catch (error) {
        problem(error);
      }
    });

    // -- hostile sources and the timeline -----------------------------------
    let hostileTimer = null;
    function refreshHostile() {
      if (hostileTimer) return;
      hostileTimer = setTimeout(async () => {
        hostileTimer = null;
        try {
          const rows = await get(`/hostile${query({ run_id: view.run?.id })}`);
          if (!rows.length) {
            replace(hostile, h("p", { class: "muted" }, "None so far. Every source an alarm names is listed here, the one with the most critical alarms first."));
            return;
          }
          replace(hostile, h("div", { class: "table-wrap" }, h("table", {},
            h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Source"), h("th", { scope: "col", class: "num" }, "Alarms"),
              h("th", { scope: "col", class: "num" }, "Critical"), h("th", { scope: "col" }, "Last (UTC)"))),
            h("tbody", {}, rows.map((row) => h("tr", {},
              h("td", { class: "alarm-route" }, row.src), h("td", { class: "num" }, count(row.alerts)),
              h("td", { class: "num" }, row.critical ? severityText("CRITICAL", count(row.critical)) : "0"),
              h("td", {}, clock(row.last_ts))))))));
        } catch (error) {
          console.warn(error);
        }
      }, 400);
    }

    async function refreshTimeline() {
      try {
        const rows = await get(`/timeline${query({ run_id: view.run?.id, limit: 200 })}`);
        if (!rows.length) {
          replace(timeline, h("li", { class: "muted" }, h("span", {}), h("span", {}), h("span", {}, "Runs, acknowledgements and your notes are recorded here, and go into the report.")));
          return;
        }
        replace(timeline, rows.map((row) => h("li", {},
          h("span", { class: "when" }, clock(row.at)), h("span", { class: "kind" }, row.kind), h("span", { class: "detail" }, row.detail))));
      } catch (error) {
        console.warn(error);
      }
    }

    async function addNote() {
      const text = noteText.value.trim();
      if (!text) {
        noteText.focus();
        return;
      }
      noteButton.disabled = true;
      try {
        await post("/timeline", { text, run_id: view.run?.id ?? null });
        noteText.value = "";
        refreshTimeline();
      } catch (error) {
        problem(error);
      } finally {
        noteButton.disabled = false;
      }
    }
    noteButton.addEventListener("click", addNote);
    noteText.addEventListener("keydown", (event) => {
      if (event.key === "Enter") addNote();
    });

    // -- the run --------------------------------------------------------------
    function drawRun(progress) {
      const run = view.run;
      if (!run) {
        replace(runState, h("span", { class: "muted" }, "Idle"));
        return;
      }
      const s = { ...(run.summary ?? {}), ...(progress ?? {}) };
      const what = run.kind === "replay" ? `Replay of ${run.params.capture}` : `Watching ${run.params.iface || "the default interface"}`;
      const learnt = run.params.learned_version ? `, ${plural(s.deviations ?? 0, "deviation")} from version ${run.params.learned_version}` : "";
      const figures = `${plural(s.alerts ?? 0, "alarm")} from ${plural(s.packets ?? 0, "OT packet")} (${count(s.frames ?? 0)} frames)${learnt}`;
      if (run.running) {
        const stop = h("button", { type: "button", "data-needs": "operate" }, "Stop");
        stop.addEventListener("click", async () => {
          stop.disabled = true;
          try {
            await post(`/runs/${run.id}/stop`);
          } catch (error) {
            problem(error);
          }
        });
        replace(runState, h("span", {}, h("b", {}, `${what}: `), figures), stop);
        start.disabled = true;
      } else {
        const ended = { done: "finished", cancelled: "stopped", failed: "failed" }[run.status] ?? run.status;
        replace(runState, h("span", { class: run.status === "failed" ? "error-text" : "muted" },
          `Run ${run.id}, ${what.toLowerCase()}, ${ended}: ${run.status === "failed" ? run.error : figures}`));
        start.disabled = false;
      }
    }

    async function loadRun() {
      try {
        if (view.runId) view.run = await get(`/runs/${view.runId}`);
        else {
          const runs = [...(await get("/runs?kind=replay&limit=1")), ...(await get("/runs?kind=watch&limit=1"))];
          runs.sort((a, b) => b.id - a.id);
          view.run = runs[0] ?? null;
        }
      } catch (error) {
        view.run = null;
      }
      drawRun();
      refreshHostile();
      refreshTimeline();
    }

    start.addEventListener("click", async () => {
      const baseline = { hmi: hmi.value, plcs: plcs.value, min_severity: floor.value, learned: learnedBox.checked && !learnedBox.disabled };
      start.disabled = true;
      try {
        let run;
        if (view.source === "replay") {
          if (!captureSelect.value) {
            toast("Choose a capture first, or generate the lab capture in the Lab.", "problem");
            start.disabled = false;
            return;
          }
          run = await post("/monitor/replay", { ...baseline, capture_id: Number(captureSelect.value), speed: Number(speed.value) });
        } else {
          run = await post("/monitor/watch", { ...baseline, iface: iface.value || null, bpf: bpf.value.trim() || null, backend: backend.value });
        }
        view.runId = run.id;
        view.run = run;
        drawRun();
        refreshTimeline();
      } catch (error) {
        problem(error);
        start.disabled = false;
      }
    });

    // -- the choices ------------------------------------------------------------
    async function loadChoices() {
      try {
        const [captures, interfaces, baseline, learned] = await Promise.all([get("/captures"), get("/interfaces"), get("/baseline"), get("/baselines")]);
        drawLearned(learned);
        replace(captureSelect, captures.length
          ? captures.map((c) => h("option", { value: c.id, selected: String(c.id) === params.get("capture") }, `${c.name}${c.packets !== null ? ` (${count(c.packets)} packets)` : ""}`))
          : h("option", { value: "" }, "No captures yet"));
        replace(iface,
          h("option", { value: "" }, "Default interface"),
          interfaces.map((i) => h("option", { value: i.name }, `${i.label}${i.addresses.length ? ` (${i.addresses.join(", ")})` : ""}${i.loopback ? ", loopback" : ""}`)));
        if (!hmi.value) hmi.value = params.get("hmi") ?? baseline.hmi;
        if (!plcs.value) plcs.value = params.get("plcs") ?? baseline.plcs;
      } catch (error) {
        problem(error);
      }
    }

    function drawLearned(learned) {
      const current = learned.current;
      learnedBox.disabled = !current;
      learnedWord.textContent = current
        ? `Watch for deviations from the learned baseline (version ${current.version}, ${plural(current.edges, "edge")})`
        : "Watch for deviations from a learned baseline: none learned yet";
      hmi.placeholder = current
        ? "blank: the learned stations"
        : "the station allowed to write, e.g. 10.10.30.10";
    }

    // -- live ------------------------------------------------------------------
    offs.push(
      on("alert", (alert) => {
        addLive(alert);
        refreshHostile();
      }),
      on("alerts.state", ({ ids, state }) => {
        applyState(ids, state);
        refreshTimeline();
      }),
      on("timeline", refreshTimeline),
      on("run.progress", (progress) => {
        if (view.run && progress.id === view.run.id) drawRun(progress);
      }),
      on("run", (event) => {
        if (event.kind !== "replay" && event.kind !== "watch") return;
        if (!view.run || event.id >= view.run.id) {
          view.runId = event.id;
          loadRun();
        }
      }),
      on("capture", loadChoices),
      on("sensors", loadSites), // a first sensor brings a new site
      on("baseline", () => get("/baselines").then(drawLearned).catch(problem)),
      on("resync", () => {
        reload();
        loadRun();
      }),
    );

    loadChoices();
    loadRun();
    loadSites().then(reload);
    return () => offs.forEach((off) => off());
  },
};
