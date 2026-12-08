// The console's frame: the alarm banner, the display keys, the status line.
// Each display is a module in js/screens; this file only routes between them
// and keeps the three always-visible strips current.

import { connect, get, link, on, post } from "./js/api.js";
import { PRIORITIES, SHAPE, WORD, clock, count, h, plural, problem, replace, severityBadge, toast } from "./js/dom.js";
import { routeText } from "./js/deviations.js";
import { SCREENS } from "./js/screens/index.js";

const shell = {
  status: null,
  banner: null,
  current: null,
  cleanup: null,
};

// -- routing -----------------------------------------------------------------
function parseHash() {
  const [path, search] = location.hash.replace(/^#\/?/, "").split("?");
  return { id: path || "overview", params: new URLSearchParams(search ?? "") };
}

export function navigate(id, params = {}) {
  const search = new URLSearchParams(params).toString();
  location.hash = `#/${id}${search ? `?${search}` : ""}`;
}

function show() {
  const { id, params } = parseHash();
  const screen = SCREENS.find((s) => s.id === id) ?? SCREENS[0];
  if (shell.cleanup) {
    try {
      shell.cleanup();
    } catch (error) {
      console.error(error);
    }
  }
  const main = document.getElementById("display");
  replace(main);
  shell.current = screen.id;
  document.title = `${screen.title} - pyscan`;
  for (const a of document.querySelectorAll("#displays a")) {
    if (a.dataset.id === screen.id) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  shell.cleanup = screen.mount(main, { params, navigate, shell, refreshBanner, refreshStatus }) ?? null;
}

// Alt+1 to Alt+9, then Alt+0 for the tenth display, as on a keyboard's number row; none past that.
function displayKey(index) {
  if (index > 9) return null;
  return index === 9 ? "0" : String(index + 1);
}

function buildNav() {
  const list = document.querySelector("#displays ul");
  SCREENS.forEach((screen, index) => {
    const key = displayKey(index);
    list.append(
      h("li", {},
        h("a", { href: `#/${screen.id}`, dataset: { id: screen.id }, title: key ? `${screen.title} (Alt+${key})` : screen.title },
          screen.title,
          key ? h("span", { class: "key", "aria-hidden": "true" }, key) : null)),
    );
  });
  document.addEventListener("keydown", (event) => {
    if (!event.altKey || event.ctrlKey || event.metaKey) return;
    const index = event.key === "0" ? 9 : Number(event.key) - 1;
    if (Number.isInteger(index) && SCREENS[index]) {
      event.preventDefault();
      navigate(SCREENS[index].id);
    }
  });
}

// -- the alarm banner --------------------------------------------------------
let bannerTimer = null;

export function refreshBanner() {
  if (bannerTimer) return;
  bannerTimer = setTimeout(async () => {
    bannerTimer = null;
    try {
      shell.banner = await get("/alerts/banner");
      drawBanner();
    } catch (error) {
      console.warn(error);
    }
  }, 150);
}

function drawBanner() {
  const { counts, newest } = shell.banner;
  const tiles = PRIORITIES.map((severity) => {
    const fresh = counts.new?.[severity] ?? 0;
    const acknowledged = counts.acknowledged?.[severity] ?? 0;
    const lit = fresh > 0;
    const label = `${WORD[severity]}: ${plural(fresh, "unacknowledged alarm")}, ${count(acknowledged)} acknowledged. Show them.`;
    return h("button", {
      type: "button",
      class: `tile ${lit ? `lit-${severity}` : ""}`,
      "aria-label": label,
      title: label,
      onclick: () => navigate("monitor", { severity, state: "open" }),
    },
    h("span", { class: "tile-shape", "aria-hidden": "true" }, SHAPE[severity]),
    h("span", { class: "tile-word" }, WORD[severity]),
    h("span", { class: "tile-count" }, count(fresh)));
  });
  replace(document.getElementById("annunciator"), tiles);

  const box = document.getElementById("newest");
  if (!newest) {
    replace(box, h("span", { class: "newest-quiet" }, "No unacknowledged alarms"));
    return;
  }
  const ack = h("button", { type: "button", class: "small" }, "Acknowledge");
  ack.addEventListener("click", async () => {
    ack.disabled = true;
    try {
      await post("/alerts/state", { ids: [newest.id], state: "acknowledged" });
      refreshBanner();
    } catch (error) {
      problem(error);
      ack.disabled = false;
    }
  });
  replace(
    box,
    h("div", { class: "newest-line" },
      severityBadge(newest.severity, "new"),
      h("span", { class: "muted nowrap" }, clock(newest.ts)),
      h("span", { class: "newest-text" },
        h("b", {}, routeText(newest)), "  ", h("span", { class: "proto-ot" }, newest.protocol),
        "  ", newest.summary)),
    ack,
  );
}

// -- the status line and the running jobs -----------------------------------
let statusTimer = null;

export async function refreshStatus() {
  try {
    shell.status = await get("/status");
    shell.engineDown = false;
  } catch (error) {
    shell.engineDown = true;
  }
  drawStatus();
  drawJobs();
}

function captureLabel(status) {
  const capture = status.capture;
  if (!capture.backend) return { text: "Live capture: not ready", attention: true };
  const library = status.npcap.applies && status.npcap.version ? `, ${status.npcap.version.split(",")[0]}` : "";
  return { text: `Live capture: ${capture.backend}${library}`, attention: false };
}

function drawStatus() {
  const line = document.getElementById("statusline");
  const status = shell.status;
  const parts = [];
  if (shell.engineDown || !status) {
    parts.push(h("span", { class: "attention" }, "Engine not answering"));
  } else {
    parts.push(h("span", {}, `pyscan ${status.version}`));
    parts.push(h("span", {}, status.mode === "desktop" ? "This computer" : `Site ${status.site}`));
    const capture = captureLabel(status);
    parts.push(h("span", { class: capture.attention ? "attention" : "" }, capture.text));
    const siem = status.siem;
    const siemText = siem.state === "Off" ? "SIEM: off" : `SIEM: ${siem.state.toLowerCase()}, ${count(siem.sent)} sent`;
    parts.push(h("span", { class: siem.state === "Failing" ? "attention" : "" }, siemText));
    const sensors = status.sensors;
    if (sensors && sensors.enrolled) {
      // A sensor that is not reporting is a site this console has stopped seeing.
      const quiet = sensors.enrolled - sensors.connected;
      parts.push(h("span", { class: quiet ? "attention" : "" },
        quiet ? `Sensors: ${count(quiet)} of ${count(sensors.enrolled)} not reporting` : `Sensors: ${count(sensors.enrolled)} reporting`));
    }
    if (status.elevated) parts.push(h("span", { class: "attention" }, "Running as Administrator"));
  }
  parts.push(h("span", { class: link.connected ? "" : "attention" }, link.connected ? "Live updates" : "Reconnecting"));
  parts.push(h("span", { class: "clock", id: "clock" }, `${clock(Date.now() / 1000)} UTC`));
  replace(line, parts);
}

const KIND = { replay: "Replay", watch: "Watching", record: "Recording", scan: "Scan", sweep: "Sweep", learn: "Learning" };

function drawJobs() {
  const box = document.getElementById("jobs");
  const jobs = shell.status?.jobs ?? [];
  if (!jobs.length) {
    replace(box, h("span", {}, "No jobs running"));
    return;
  }
  replace(
    box,
    jobs.map((job) => {
      const stop = h("button", { type: "button", class: "small", "aria-label": `Stop ${KIND[job.kind] ?? job.kind} ${job.id}` }, "Stop");
      stop.addEventListener("click", async () => {
        stop.disabled = true;
        try {
          await post(`/runs/${job.id}/stop`);
        } catch (error) {
          problem(error);
        }
      });
      return h("span", { class: "job-chip" }, `${KIND[job.kind] ?? job.kind} ${job.id}`, stop);
    }),
  );
}

// -- start -------------------------------------------------------------------
function start() {
  buildNav();
  window.addEventListener("hashchange", show);
  show();

  on("alert", refreshBanner);
  on("alerts.state", refreshBanner);
  on("resync", () => {
    refreshBanner();
    refreshStatus();
  });
  on("run", (run) => {
    refreshStatus();
    if (run.status === "failed" && run.error) toast(`Run ${run.id} failed: ${run.error}`, "problem");
  });
  on("sensors", (summary) => {
    if (shell.status) {
      shell.status.sensors = summary;
      drawStatus();
    }
  });
  on("siem", (data) => {
    if (shell.status) {
      shell.status.siem = data.summary;
      drawStatus();
    }
  });
  on("link", (state) => {
    drawStatus();
    if (state.connected) {
      refreshBanner();
      refreshStatus();
    }
  });

  connect();
  refreshBanner();
  refreshStatus();
  statusTimer = setInterval(refreshStatus, 15000);
  setInterval(() => {
    const node = document.getElementById("clock");
    if (node) node.textContent = `${clock(Date.now() / 1000)} UTC`;
  }, 1000);
  return statusTimer;
}

start();
