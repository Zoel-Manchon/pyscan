// Overview: what this computer can do, and what is happening now.

import { get, on } from "../api.js";
import { PRIORITIES, ago, count, dateTime, empty, h, plural, replace, severityText, table } from "../dom.js";

const KIND = { replay: "Replay", watch: "Watch", record: "Recording", scan: "Scan", sweep: "Sweep", learn: "Learn", sensor: "Sensor" };

function runSummary(run) {
  const s = run.summary ?? {};
  if (run.kind === "replay" || run.kind === "watch") return `${plural(s.alerts ?? 0, "alert")} from ${plural(s.packets ?? 0, "OT packet")}`;
  if (run.kind === "record") return `${plural(s.packets ?? 0, "packet")} recorded`;
  if (run.kind === "learn") return s.version ? `Version ${s.version}: ${plural(s.edges ?? 0, "edge")}` : `${plural(s.edges ?? 0, "edge")}, not saved`;
  if (run.kind === "scan" || run.kind === "sweep") return s.open !== undefined ? `${plural(s.open, "open port")}` : "";
  if (run.kind === "sensor") return `${plural(s.alerts ?? 0, "alert")} from ${plural(s.frames ?? 0, "frame")}`;
  return "";
}

function runTarget(run) {
  const p = run.params ?? {};
  if (run.kind === "sensor") return `${p.name ?? "sensor"} at ${p.site ?? run.site}`;
  return p.capture ?? p.target ?? p.network ?? p.iface ?? (["watch", "record", "learn"].includes(run.kind) ? "default interface" : "-");
}

export function statusWord(run) {
  if (run.running) return "Running";
  return { done: "Done", cancelled: "Stopped", failed: "Failed" }[run.status] ?? run.status;
}

function capturePlate(status) {
  const { npcap, capture } = status;
  const plate = h("section", { class: `plate ${capture.backend ? "" : "failing"}`, "aria-labelledby": "plate-capture" });
  plate.append(h("div", { class: "plate-head" }, h("h3", { id: "plate-capture" }, "Live capture"),
    h("span", { class: "muted" }, capture.backend ? `Back end: ${capture.backend}` : "Not ready")));

  if (npcap.applies && !npcap.installed) {
    plate.append(
      h("p", {}, "Npcap is not installed. pyscan reads live traffic on Windows through Npcap, and Npcap's licence does not let pyscan include it."),
      h("ol", { class: "steps" },
        h("li", {}, h("span", {}, "Download Npcap from ", h("a", { href: npcap.url, target: "_blank", rel: "noreferrer" }, "npcap.com"), ".")),
        h("li", {}, h("span", {}, "Install it. Leave “Restrict Npcap driver's access to Administrators only” unticked, so pyscan never needs Administrator.")),
        h("li", {}, h("span", {}, "Restart pyscan."))),
      h("p", { class: "hint" }, "Reading capture files, the monitor replay, the lab and every report work without Npcap."),
    );
    return plate;
  }

  const facts = h("dl", { class: "facts" });
  if (npcap.applies) {
    facts.append(h("dt", {}, "Npcap"), h("dd", {}, npcap.version ?? "Installed"));
    facts.append(h("dt", {}, "Access"), h("dd", { class: npcap.admin_only ? "error-text" : "" },
      npcap.admin_only
        ? "Administrators only: live capture will fail for a standard user. Reinstall Npcap with that option unticked."
        : "Any user: live capture needs no Administrator."));
  }
  for (const backend of capture.backends) {
    facts.append(h("dt", {}, backend.name), h("dd", { class: backend.available ? "" : "muted" },
      backend.available ? (backend.name === capture.backend ? "Available, in use" : "Available") : backend.reason));
  }
  plate.append(facts);
  if (capture.problem) plate.append(h("p", { class: "error-text" }, capture.problem));
  return plate;
}

function alarmsPlate(status, navigate) {
  const counts = status.alerts;
  const total = (state) => Object.values(counts[state] ?? {}).reduce((a, b) => a + b, 0);
  const rows = PRIORITIES.filter((p) => (counts.new?.[p] ?? 0) + (counts.acknowledged?.[p] ?? 0) > 0);
  return h("section", { class: "plate", "aria-labelledby": "plate-alarms" },
    h("div", { class: "plate-head" }, h("h3", { id: "plate-alarms" }, "Alarms"),
      h("button", { type: "button", class: "quiet", onclick: () => navigate("monitor") }, "Open the monitor")),
    h("div", { class: "figures" },
      h("div", {}, h("span", { class: "figure" }, count(total("new"))), h("span", { class: "label" }, "Unacknowledged")),
      h("div", {}, h("span", { class: "figure" }, count(total("acknowledged"))), h("span", { class: "label" }, "Acknowledged")),
      h("div", {}, h("span", { class: "figure" }, count(total("closed"))), h("span", { class: "label" }, "Closed"))),
    rows.length
      ? h("dl", { class: "facts" },
        rows.flatMap((p) => [h("dt", {}, severityText(p)),
          h("dd", {}, `${count(counts.new?.[p] ?? 0)} new, ${count(counts.acknowledged?.[p] ?? 0)} acknowledged`)]))
      : h("p", { class: "muted" }, "Nothing open."));
}

function siemPlate(status, navigate) {
  const siem = status.siem;
  const failing = siem.state === "Failing";
  return h("section", { class: `plate ${failing ? "failing" : ""}`, "aria-labelledby": "plate-siem" },
    h("div", { class: "plate-head" }, h("h3", { id: "plate-siem" }, "SIEM link"),
      h("button", { type: "button", class: "quiet", onclick: () => navigate("siem") }, siem.destinations ? "Open SIEM" : "Set up forwarding")),
    h("dl", { class: "facts" },
      h("dt", {}, "State"), h("dd", {}, siem.state === "Off" ? "Off: no destination is enabled" : siem.state),
      h("dt", {}, "Destinations"), h("dd", {}, count(siem.destinations)),
      h("dt", {}, "Sent"), h("dd", {}, count(siem.sent)),
      h("dt", {}, "Failed"), h("dd", { class: siem.failed ? "error-text" : "" }, count(siem.failed))));
}

// Shown only on a console that takes sensors. One not reporting is a site the console no longer sees.
function sensorsPlate(status, navigate) {
  const sensors = status.sensors;
  const quiet = sensors.enrolled - sensors.connected;
  const others = (status.sites ?? []).filter((site) => site !== status.site).length;
  return h("section", { class: `plate ${quiet ? "failing" : ""}`, "aria-labelledby": "plate-sensors" },
    h("div", { class: "plate-head" }, h("h3", { id: "plate-sensors" }, "Sensors"),
      h("button", { type: "button", class: "quiet", onclick: () => navigate("sensors") }, sensors.enrolled ? "Open Sensors" : "Add a sensor")),
    h("dl", { class: "facts" },
      h("dt", {}, "Listening on"), h("dd", { class: "mono" }, sensors.listening),
      h("dt", {}, "Enrolled"), h("dd", {}, count(sensors.enrolled)),
      h("dt", {}, "Reporting"), h("dd", { class: quiet ? "error-text" : "" },
        quiet ? `${count(sensors.connected)}: ${plural(quiet, "sensor")} not reporting` : count(sensors.connected)),
      h("dt", {}, "Other sites"), h("dd", {}, count(others))));
}

function enginePlate(status) {
  return h("section", { class: "plate", "aria-labelledby": "plate-engine" },
    h("div", { class: "plate-head" }, h("h3", { id: "plate-engine" }, "Engine")),
    h("dl", { class: "facts" },
      h("dt", {}, "Version"), h("dd", {}, `pyscan ${status.version}`),
      h("dt", {}, "Mode"), h("dd", {}, status.mode === "desktop" ? "Desktop window, this computer only" : `Served to browsers, site ${status.site}`),
      h("dt", {}, "Privileges"), h("dd", { class: status.elevated ? "error-text" : "" },
        status.elevated ? "Administrator. Nothing here needs it: a standard user is safer." : "Standard user"),
      status.data_dir ? [h("dt", {}, "Data folder"), h("dd", {}, status.data_dir)] : null,
      h("dt", {}, "Started"), h("dd", {}, `${dateTime(status.started)} UTC (${ago(status.started)})`),
      h("dt", {}, "Database"), h("dd", {}, `Schema ${status.schema}`)));
}

function gettingStarted(navigate) {
  // The lab's steps need the operate permission: a viewer is not offered them.
  return h("section", { class: "plate", "aria-labelledby": "plate-start", "data-needs": "operate" },
    h("div", { class: "plate-head" }, h("h3", { id: "plate-start" }, "First time here"),
      h("button", { type: "button", class: "primary", onclick: () => navigate("lab") }, "Open the lab")),
    h("ol", { class: "steps" },
      h("li", {}, h("span", {}, "Generate the lab captures: a normal shift, and the same plant under attack.")),
      h("li", {}, h("span", {}, "Learn the baseline from the normal shift: who talks to whom, and how.")),
      h("li", {}, h("span", {}, "Replay the attack and watch the alarms light the banner.")),
      h("li", {}, h("span", {}, "Acknowledge them, add what you would have done to the timeline.")),
      h("li", {}, h("span", {}, "Write the incident report, and send a test event to your SIEM."))));
}

export default {
  id: "overview",
  title: "Overview",
  mount(root, { navigate }) {
    const head = h("div", { class: "display-head" },
      h("div", {}, h("h1", {}, "Overview"), h("p", {}, "What this console can do here, and what it is doing now.")));
    const plates = h("div", { class: "grid-2" });
    const recent = h("section", { class: "plate", "aria-labelledby": "plate-runs" });
    root.append(head, plates, h("div", { class: "stack" }, recent));
    recent.classList.add("spaced");

    const draw = async () => {
      let status;
      let runs;
      try {
        [status, runs] = await Promise.all([get("/status"), get("/runs?limit=12")]);
      } catch (error) {
        replace(plates, h("p", { class: "error-text" }, error.message));
        return;
      }
      replace(plates, capturePlate(status), alarmsPlate(status, navigate), siemPlate(status, navigate),
        status.sensors ? sensorsPlate(status, navigate) : null, enginePlate(status));
      if (!runs.length) {
        replace(recent, gettingStarted(navigate));
        recent.classList.remove("plate");
        return;
      }
      recent.classList.add("plate");
      replace(recent,
        h("div", { class: "plate-head" }, h("h3", { id: "plate-runs" }, "Recent runs")),
        table(
          [
            { label: "Run", cell: (r) => String(r.id), num: true },
            { label: "What", cell: (r) => KIND[r.kind] ?? r.kind },
            { label: "On", cell: runTarget },
            { label: "Started (UTC)", cell: (r) => dateTime(r.started_at) },
            { label: "State", cell: (r) => (r.status === "failed" ? h("span", { class: "error-text", title: r.error ?? "" }, "Failed") : statusWord(r)) },
            { label: "Result", cell: runSummary },
          ],
          runs,
          {
            caption: "Recent runs",
            onSelect: (r) => {
              if (r.kind === "replay" || r.kind === "watch") navigate("monitor", { run: r.id });
              else if (r.kind === "scan") navigate("scan", { run: r.id });
              else if (r.kind === "sweep") navigate("sweep", { run: r.id });
              else if (r.kind === "sensor") navigate("monitor", { site: r.site });
              else navigate("captures");
            },
          },
        ));
    };

    draw();
    const offs = [on("run", draw), on("siem", () => {}), on("sensors", draw), on("resync", draw)];
    const timer = setInterval(draw, 20000);
    return () => {
      offs.forEach((off) => off());
      clearInterval(timer);
    };
  },
};
