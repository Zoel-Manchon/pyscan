// The learned baseline: who talks to whom on the OT network, in which
// protocol and with which class of operation, learned from a capture or a
// window of normal operation. The monitor raises an alarm on whatever departs
// from it. A deviation someone planned is accepted into a new version, after
// the operator has read what would change; nothing is edited in place.

import { get, on, post, query } from "../api.js";
import {
  SHAPE, WORD, clock, count, dateTime, empty, field, h, plural, problem, replace, segmented, severityBadge, table, toast,
} from "../dom.js";
import { OPS, STRONG_OPS, acceptDeviation, acceptedText, opWord, route } from "../deviations.js";
import { eventSite, sitePicker } from "../sites.js";

const MAX_GRID = 28; // addresses on either axis; past this the list reads better than a grid
const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, INFO: 3 };
const SHORT = { Modbus: "Modbus", "IEC-104": "104", S7comm: "S7", DNP3: "DNP3", "EtherNet/IP": "ENIP" };
const ROLE_SHORT = { hmi: "HMI", engineering: "Engineering", plcs: "PLC" };

function octets(address) {
  const parts = address.split(".").map(Number);
  return parts.length === 4 && parts.every(Number.isInteger) ? parts : null;
}

function byAddress(a, b) {
  const x = octets(a);
  const y = octets(b);
  if (x && y) {
    for (let i = 0; i < 4; i += 1) if (x[i] !== y[i]) return x[i] - y[i];
    return 0;
  }
  return a.localeCompare(b);
}

export default {
  id: "baseline",
  title: "Baseline",
  mount(root, { navigate }) {
    const view = {
      learned: null, // the versions, the newest one's summary and suggestion
      version: null, // the version on screen
      matrix: null,
      deviations: [],
      layout: "grid",
      source: "capture",
      learning: null, // the run learning now, if any
      followNewest: true, // false while the operator looks at an older version
    };
    const offs = [];
    // Each site learns its own baseline: one plant's normal is not another's.
    const picker = sitePicker(() => {
      view.matrix = null;
      view.followNewest = true;
      replace(progress);
      drawLearnSource();
      loadLearned().then(loadDeviations);
    });
    const remote = () => picker.current?.local === false;
    const siteParam = () => picker.current?.name;

    const headState = h("div", { class: "display-actions", "aria-live": "polite" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("div", { class: "title-row" }, h("h1", {}, "Learned baseline"), picker.node),
        h("p", {}, "Who talks to whom on the OT network, learned from normal operation. The monitor raises an alarm on whatever departs from it.")),
      headState));

    // -- the matrix ---------------------------------------------------------------
    const versionSelect = h("select", { "aria-label": "Version shown" });
    const layout = segmented([["grid", "Matrix"], ["list", "List"]], view.layout, (key) => {
      view.layout = key;
      drawMatrix();
    }, "Layout");
    const matrixBox = h("div");
    const legend = h("div", { class: "matrix-legend" },
      Object.entries(OPS).map(([op, [letter, word]]) =>
        h("span", {}, h("span", { class: `op ${STRONG_OPS.has(op) ? "strong" : ""}`, "aria-hidden": "true" }, letter), word)),
      h("span", {}, h("span", { class: "dev-key", "aria-hidden": "true" }, SHAPE.CRITICAL), "An open deviation, in its priority's colour"));

    // -- learning -----------------------------------------------------------------
    const captureSelect = h("select", { id: "learn-capture" });
    const iface = h("select", { id: "learn-iface" });
    const minutes = h("input", { id: "learn-minutes", type: "number", min: "1", max: "10080", value: "60", class: "count-input" });
    const note = h("input", { id: "learn-note", maxlength: "500", placeholder: "e.g. Night shift, no maintenance", autocomplete: "off" });
    const learn = h("button", { type: "button", class: "primary" }, "Learn a new version");
    const progress = h("div", { class: "learn-progress", "aria-live": "polite" });
    const captureFields = h("div", { class: "stack" }, field("Capture of normal operation", captureSelect));
    const wireFields = h("div", { class: "row", hidden: true }, field("Interface", iface), field("Minutes", minutes));
    const source = segmented([["capture", "From a capture"], ["wire", "From the wire"]], view.source, (key) => {
      view.source = key;
      drawLearnSource();
    }, "Learn from");
    // Another site learns on its own sensors: this console's captures and interfaces are not on its network.
    const sensorSelect = h("select", { id: "learn-sensor" });
    const sensorMinutes = h("input", { id: "learn-sensor-minutes", type: "number", min: "1", max: "10080", value: "60", class: "count-input" });
    const sensorFields = h("div", { class: "stack", hidden: true },
      h("p", { class: "hint" }, "This site learns on its own sensors, from the wire each one watches. The console keeps what it learns as the next version."),
      h("div", { class: "row" }, h("div", { class: "spacer" }, field("Sensor", sensorSelect)), field("Minutes", sensorMinutes)));

    function drawLearnSource() {
      const away = remote();
      source.hidden = away;
      captureFields.hidden = away || view.source !== "capture";
      wireFields.hidden = away || view.source !== "wire";
      sensorFields.hidden = !away;
      learn.textContent = away ? "Ask the sensor to learn" : "Learn a new version";
    }

    const suggestionBox = h("div");
    const versionsBox = h("div");
    const deviationList = h("div", { class: "alarms", role: "list", "aria-label": "Deviations" });
    const deviationCount = h("span", { class: "muted" });

    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "baseline-matrix" },
          h("div", { class: "plate-head" }, h("h3", { id: "baseline-matrix" }, "Communication matrix"),
            h("div", { class: "row" }, layout, versionSelect)),
          matrixBox, legend),
        h("section", { class: "plate", "aria-labelledby": "baseline-deviations" },
          h("div", { class: "plate-head" }, h("h3", { id: "baseline-deviations" }, "Deviations to review"), deviationCount),
          deviationList)),
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "baseline-learn", "data-needs": "configure" },
          h("div", { class: "plate-head" }, h("h3", { id: "baseline-learn" }, "Learn"), source),
          h("div", { class: "stack" },
            captureFields, wireFields, sensorFields, field("Note", note),
            h("p", { class: "hint" }, "Learn from a stretch with no maintenance in it: everything it holds becomes normal. Learning only listens; it sends nothing."),
            h("div", { class: "row" }, learn), progress)),
        h("section", { class: "plate", "aria-labelledby": "baseline-roles" },
          h("div", { class: "plate-head" }, h("h3", { id: "baseline-roles" }, "Suggested roles")), suggestionBox),
        h("section", { class: "plate", "aria-labelledby": "baseline-versions" },
          h("div", { class: "plate-head" }, h("h3", { id: "baseline-versions" }, "Versions")), versionsBox))));

    // -- drawing --------------------------------------------------------------------
    function roles() {
      const suggestion = view.matrix?.suggestion ?? view.learned?.current?.suggestion;
      const out = new Map();
      if (!suggestion) return out;
      for (const [key, word] of Object.entries(ROLE_SHORT)) for (const address of suggestion[key] ?? []) out.set(address, word);
      return out;
    }

    function drawHead() {
      const current = view.learned?.current;
      const parts = [];
      if (view.learning) parts.push(h("span", {}, h("b", {}, "Learning "), `run ${view.learning}`));
      else if (current) parts.push(h("span", { class: "muted" }, `Version ${current.version}: ${plural(current.edges, "edge")}, learned ${dateTime(current.created_at)} UTC`));
      else parts.push(h("span", { class: "muted" }, "Nothing learned yet"));
      replace(headState, parts);
    }

    function openDeviations() {
      // Marks belong on the newest version only: an older one is history.
      if (!view.matrix || view.matrix.version !== view.learned?.current?.version) return new Map();
      const cells = new Map();
      for (const alert of view.deviations) {
        const [src, dst] = alert.key ?? [];
        if (!src || !dst) continue;
        const key = `${src}|${dst}`;
        if (!cells.has(key)) cells.set(key, []);
        cells.get(key).push(alert);
      }
      return cells;
    }

    function drawGrid(edges, marks) {
      const sources = [...new Set([...edges.map((e) => e.src), ...[...marks.keys()].map((k) => k.split("|")[0])])].sort(byAddress);
      const targets = [...new Set([...edges.map((e) => e.dst), ...[...marks.keys()].map((k) => k.split("|")[1])])].sort(byAddress);
      if (sources.length > MAX_GRID || targets.length > MAX_GRID) return null;
      const role = roles();
      const cell = new Map();
      for (const edge of edges) {
        const key = `${edge.src}|${edge.dst}`;
        if (!cell.has(key)) cell.set(key, new Map());
        const protocols = cell.get(key);
        if (!protocols.has(edge.protocol)) protocols.set(edge.protocol, []);
        protocols.get(edge.protocol).push(edge);
      }
      const header = (address, scope) => h("th", { scope }, address, role.has(address) ? h("span", { class: "role" }, role.get(address)) : null);
      const rows = sources.map((src) => h("tr", {},
        header(src, "row"),
        targets.map((dst) => {
          const key = `${src}|${dst}`;
          const protocols = cell.get(key);
          const alarms = (marks.get(key) ?? []).slice().sort((a, b) => RANK[a.severity] - RANK[b.severity]);
          const worst = alarms[0]?.severity;
          const td = h("td", { class: [protocols ? "edge" : "", worst ? `dev dev-${worst}` : ""].join(" ").trim() });
          if (src === dst) td.classList.add("self");
          for (const [protocol, list] of protocols ?? []) {
            const ops = list.slice().sort((a, b) => Object.keys(OPS).indexOf(a.op) - Object.keys(OPS).indexOf(b.op));
            td.append(h("div", { class: "cell-proto" },
              h("span", { class: "p", title: protocol }, SHORT[protocol] ?? protocol),
              ops.map((edge) => h("abbr", {
                class: `op ${STRONG_OPS.has(edge.op) ? "strong" : ""}`,
                title: `${opWord(edge.op)}: ${plural(edge.count, "packet")}${edge.names.length ? `, ${edge.names.join(", ")}` : ""}`,
              }, OPS[edge.op]?.[0] ?? "?"))));
          }
          if (alarms.length) {
            const label = alarms.map((a) => `${WORD[a.severity]}: ${a.summary}`).join("\n");
            td.append(h("button", {
              type: "button",
              class: `dev-mark ${worst}`,
              title: label,
              "aria-label": `${plural(alarms.length, "open deviation")} from ${src} to ${dst}. Show ${alarms.length === 1 ? "it" : "them"}.`,
              onclick: () => document.getElementById(`deviation-${alarms[0].id}`)?.focus(),
            }, SHAPE[worst], alarms.length > 1 ? ` ${alarms.length}` : ""));
          }
          if (!protocols && !alarms.length) td.append(h("span", { class: "visually-hidden" }, "nothing"));
          return td;
        })));
      return h("div", { class: "table-wrap" },
        h("table", { class: "matrix" },
          h("caption", { class: "visually-hidden" }, "Communication matrix: sources down the side, destinations across the top"),
          h("thead", {}, h("tr", {}, h("td", { class: "corner" }, h("span", {}, "From"), h("span", {}, "To")),
            targets.map((dst) => header(dst, "col")))),
          h("tbody", {}, rows)));
    }

    function drawList(edges) {
      return table(
        [
          { label: "Source", cell: (e) => h("span", { class: "alarm-route" }, e.src) },
          { label: "Destination", cell: (e) => h("span", { class: "alarm-route" }, e.dst) },
          { label: "Protocol", cell: (e) => h("span", { class: "proto-ot" }, e.protocol) },
          { label: "Operation", cell: (e) => opWord(e.op) },
          { label: "Packets", cell: (e) => count(e.count), num: true },
          { label: "Seen as", cell: (e) => e.names.join(", ") || "-" },
          { label: "Last seen (UTC)", cell: (e) => dateTime(e.last), class: "nowrap" },
        ],
        edges,
        { caption: "Communication matrix" },
      );
    }

    function drawMatrix() {
      const matrix = view.matrix;
      if (!matrix && remote()) {
        replace(matrixBox, empty(`No baseline learned for site ${picker.current.name} yet`,
          "Ask one of its sensors to learn from its wire, over a stretch of normal operation."));
        return;
      }
      if (!matrix) {
        replace(matrixBox, empty("No baseline learned yet",
          "Learn one from a capture of normal operation, or from a window of live traffic. The lab has a normal shift to learn from.",
          h("button", { type: "button", onclick: () => navigate("lab") }, "Open the lab")));
        return;
      }
      const marks = openDeviations();
      const grid = view.layout === "grid" ? drawGrid(matrix.edges, marks) : null;
      if (view.layout === "grid" && !grid) {
        replace(matrixBox, h("p", { class: "hint" }, `Too many addresses for a grid (more than ${MAX_GRID} on a side): the list follows.`), drawList(matrix.edges));
      } else {
        replace(matrixBox, grid ?? drawList(matrix.edges));
      }
      matrixBox.querySelector(".table-wrap")?.classList.add("scroll-tall");
    }

    function drawSuggestion() {
      const suggestion = view.learned?.current?.suggestion;
      if (!suggestion) {
        replace(suggestionBox, h("p", { class: "muted" }, "Learn a baseline and it suggests the HMI, the engineering workstation and the PLCs, from what each address did."));
        return;
      }
      const group = (label, addresses) => (addresses.length
        ? [h("dt", {}, label), h("dd", {}, addresses.map((address) => h("div", { class: "suggested" },
          h("b", {}, address), h("div", { class: "hint" }, suggestion.evidence[address] ?? ""))))]
        : null);
      replace(suggestionBox,
        h("dl", { class: "facts" },
          group("HMI", suggestion.hmi),
          group("Engineering", suggestion.engineering),
          group("PLCs and RTUs", suggestion.plcs),
          suggestion.others.length ? [h("dt", {}, "Also sent requests"), h("dd", {}, suggestion.others.join(", "))] : null),
        h("p", { class: "hint spaced" }, "With its HMI field blank, the monitor treats the HMI and the engineering workstation as authorised and protects the PLCs."));
    }

    function drawVersions() {
      const versions = view.learned?.versions ?? [];
      replace(versionSelect, versions.length
        ? versions.map((v) => h("option", { value: v.version, selected: v.version === view.matrix?.version }, `Version ${v.version}`))
        : h("option", { value: "" }, "No versions"));
      versionSelect.disabled = !versions.length;
      if (!versions.length) {
        replace(versionsBox, h("p", { class: "muted" }, "None yet. Each learning run and each accepted deviation makes a new version; none is ever changed."));
        return;
      }
      replace(versionsBox, h("ul", { class: "pick-list" }, versions.map((v) => h("li", {},
        h("button", { type: "button", "aria-current": v.version === view.matrix?.version ? "true" : undefined, onclick: () => show(v.version) },
          h("span", { class: "pick-name" }, `Version ${v.version}: ${plural(v.edges, "edge")}`),
          h("span", { class: "pick-meta" }, `${dateTime(v.created_at)} UTC, ${v.author}, ${v.origin}`),
          v.note ? h("span", { class: "pick-meta" }, v.note) : null)))));
    }

    function deviationItem(alert) {
      const about = `deviation-${alert.id}-summary`;
      const accept = h("button", { type: "button", class: "small", "aria-describedby": about, "data-needs": "configure" }, "Accept");
      // aria-disabled, not disabled: a disabled button drops the focus, and the list
      // needs it to know where the operator was when the item goes.
      accept.addEventListener("click", async () => {
        if (accept.getAttribute("aria-disabled") === "true") return;
        accept.setAttribute("aria-disabled", "true");
        try {
          const done = await acceptDeviation(alert.id);
          if (done) toast(acceptedText(done));
        } catch (error) {
          problem(error);
        } finally {
          accept.removeAttribute("aria-disabled");
        }
      });
      const move = async (state) => {
        try {
          await post("/alerts/state", { ids: [alert.id], state });
        } catch (error) {
          problem(error);
        }
      };
      return h("div", { class: `alarm ${alert.state}`, role: "listitem", id: `deviation-${alert.id}`, tabindex: "-1" },
        severityBadge(alert.severity, alert.state),
        h("div", { class: "alarm-when" }, clock(alert.ts)),
        h("div", { class: "alarm-body" },
          h("div", {}, h("span", { class: "alarm-route" }, route(alert)), h("span", { class: "proto-ot" }, alert.protocol)),
          h("div", { class: "alarm-summary", id: about }, alert.summary),
          h("div", { class: "alarm-more" }, "ATT&CK ", h("b", {}, alert.technique))),
        h("div", { class: "alarm-actions" },
          accept,
          alert.state === "new" ? h("button", { type: "button", class: "small", "aria-describedby": about, "data-needs": "operate", onclick: () => move("acknowledged") }, "Acknowledge") : null,
          h("button", { type: "button", class: "small", "aria-describedby": about, "data-needs": "operate", onclick: () => move("closed") }, "Close")));
    }

    function drawDeviations() {
      // A keyboard user working down the list keeps their place when the one they closed goes.
      const items = [...deviationList.children];
      const at = items.findIndex((item) => item.contains(document.activeElement));
      deviationCount.textContent = view.deviations.length ? plural(view.deviations.length, "open deviation") : "";
      if (!view.deviations.length) {
        replace(deviationList, empty("Nothing to review",
          view.learned?.current
            ? "Replay a capture or watch an interface: what departs from the baseline is listed here."
            : "Once a baseline is learned, what departs from it is listed here."));
        return;
      }
      replace(deviationList, view.deviations.map(deviationItem));
      if (at >= 0) deviationList.children[Math.min(at, deviationList.children.length - 1)]?.focus();
    }

    // -- loading --------------------------------------------------------------------
    async function show(version) {
      try {
        view.matrix = await get(`/baselines/${version}${query({ site: siteParam() })}`);
      } catch (error) {
        problem(error);
        return;
      }
      drawVersions();
      drawMatrix();
    }

    async function loadLearned() {
      try {
        await picker.refresh();
        view.learned = await get(`/baselines${query({ site: siteParam() })}`);
      } catch (error) {
        problem(error);
        return;
      }
      view.learning = view.learned.learning[0] ?? null;
      learn.disabled = Boolean(view.learning);
      drawLearnSource();
      if (remote()) await loadSensors();
      drawHead();
      drawSuggestion();
      const current = view.learned.current;
      const keep = view.matrix && !view.followNewest && view.learned.versions.some((v) => v.version === view.matrix.version);
      if (current && !keep) {
        await show(current.version);
      } else {
        drawVersions();
        drawMatrix();
      }
    }

    async function loadDeviations() {
      try {
        view.deviations = await get(`/alerts${query({ category: "deviation", state: ["new", "acknowledged"], site: siteParam(), limit: 200 })}`);
      } catch (error) {
        problem(error);
      }
      drawDeviations();
      drawMatrix();
    }

    // A replay raises its deviations in a burst: one reload per burst.
    let pending = null;
    function later() {
      if (pending) return;
      pending = setTimeout(() => {
        pending = null;
        loadDeviations();
      }, 300);
    }

    async function loadChoices() {
      try {
        const [captures, interfaces] = await Promise.all([get("/captures"), get("/interfaces")]);
        const usable = captures.filter((c) => c.available);
        const normal = usable.find((c) => c.name.startsWith("Lab normal shift"));
        replace(captureSelect, usable.length
          ? usable.map((c) => h("option", { value: c.id, selected: c === normal }, `${c.name}${c.packets !== null ? ` (${count(c.packets)} packets)` : ""}`))
          : h("option", { value: "" }, "No captures yet"));
        replace(iface, h("option", { value: "" }, "Default interface"),
          interfaces.map((i) => h("option", { value: i.name }, `${i.label}${i.addresses.length ? ` (${i.addresses.join(", ")})` : ""}`)));
      } catch (error) {
        problem(error);
      }
    }

    // The site's sensors that can learn now: those connected. One already learning says so.
    async function loadSensors() {
      let data;
      try {
        data = await get("/sensors");
      } catch (error) {
        problem(error);
        return;
      }
      const mine = (data.sensors ?? []).filter((s) => s.site === picker.current?.name && s.state === "connected");
      const kept = sensorSelect.value;
      replace(sensorSelect, mine.length
        ? mine.map((s) => h("option", { value: s.id, selected: String(s.id) === kept },
          `${s.name}${s.learning !== null && s.learning !== undefined ? ", learning now" : ""}`))
        : h("option", { value: "" }, "No sensor of this site is reporting"));
      sensorSelect.disabled = !mine.length;
      const busy = mine.find((s) => s.learning !== null && s.learning !== undefined);
      if (busy && !progress.textContent) {
        replace(progress, h("span", { class: "muted" }, `${busy.name} is learning: about ${plural(Math.max(1, Math.round(busy.learning / 60)), "minute")} left.`));
      }
    }

    async function learnOnSensor() {
      const value = Number(sensorMinutes.value);
      if (!sensorSelect.value) {
        toast("No sensor of this site is reporting: one has to be connected to learn.", "problem");
        return;
      }
      if (!Number.isInteger(value) || value < 1 || value > 10080) {
        toast("A sensor learns for between 1 minute and 7 days (10080 minutes).", "problem");
        sensorMinutes.focus();
        return;
      }
      const name = sensorSelect.selectedOptions[0]?.textContent ?? "The sensor";
      learn.disabled = true;
      try {
        await post(`/sensors/${sensorSelect.value}/learn`, { seconds: value * 60, note: note.value.trim() });
        view.followNewest = true;
        replace(progress, h("span", { class: "muted" }, `Asked ${name} to learn for ${plural(value, "minute")}. The new version shows here once it reports it.`));
      } catch (error) {
        problem(error);
      } finally {
        learn.disabled = false;
      }
    }

    versionSelect.addEventListener("change", () => {
      view.followNewest = Number(versionSelect.value) === view.learned?.current?.version;
      show(Number(versionSelect.value));
    });

    learn.addEventListener("click", async () => {
      if (remote()) {
        learnOnSensor();
        return;
      }
      const body = { note: note.value.trim() };
      if (view.source === "capture") {
        if (!captureSelect.value) {
          toast("Choose a capture first, or generate the lab captures in the Lab.", "problem");
          return;
        }
        body.capture_id = Number(captureSelect.value);
      } else {
        const value = Number(minutes.value);
        if (!Number.isInteger(value) || value < 1 || value > 10080) {
          toast("Learn from the wire for between 1 minute and 7 days (10080 minutes).", "problem");
          minutes.focus();
          return;
        }
        body.iface = iface.value || null;
        body.seconds = value * 60;
      }
      learn.disabled = true;
      try {
        const run = await post("/baselines/learn", body);
        view.learning = run.id;
        view.followNewest = true;
        replace(progress, h("span", { class: "muted" }, "Learning..."));
        drawHead();
      } catch (error) {
        problem(error);
        learn.disabled = false;
      }
    });

    function drawProgress(p) {
      const stop = h("button", { type: "button", class: "small", "data-needs": "operate" }, "Stop");
      stop.addEventListener("click", async () => {
        stop.disabled = true;
        try {
          await post(`/runs/${p.id}/stop`);
        } catch (error) {
          problem(error);
        }
      });
      replace(progress, h("div", { class: "row" },
        h("span", {}, `${plural(p.edges ?? 0, "edge")} from ${plural(p.packets ?? 0, "OT packet")} (${count(p.frames ?? 0)} frames)`), stop));
    }

    offs.push(
      on("run.progress", (p) => {
        if (p.kind === "learn") drawProgress(p);
      }),
      on("run", async (event) => {
        if (event.kind !== "learn" || event.status === "running") return;
        if (event.status === "failed") {
          replace(progress, h("span", { class: "error-text" }, event.error));
        } else if (event.status === "cancelled") {
          replace(progress, h("span", { class: "muted" }, "Stopped: nothing was saved."));
        } else {
          const run = await get(`/runs/${event.id}`).catch(() => null);
          replace(progress, h("span", { class: "muted" }, run?.summary?.version
            ? `Learned version ${run.summary.version}: ${plural(run.summary.edges, "edge")} from ${plural(run.summary.packets, "OT packet")}.`
            : "Done."));
        }
        view.learning = null;
        learn.disabled = false;
        loadLearned();
      }),
      on("baseline", (event) => {
        if (eventSite(event, picker.sites) === picker.current?.name) {
          if (remote()) replace(progress);
          loadLearned();
        } else {
          picker.refresh().catch(() => {});
        }
      }),
      on("alert", (alert) => {
        if (alert.category === "deviation" && eventSite(alert, picker.sites) === picker.current?.name) later();
      }),
      on("sensors", () => {
        picker.refresh().catch(() => {});
        if (remote()) loadSensors();
      }),
      on("alerts.state", later),
      () => clearTimeout(pending),
      on("capture", loadChoices),
      on("resync", () => {
        loadLearned();
        loadDeviations();
      }),
    );

    loadChoices();
    loadLearned().then(loadDeviations);
    return () => offs.forEach((off) => off());
  },
};
