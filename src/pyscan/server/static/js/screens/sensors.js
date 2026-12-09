// Sensors: pyscan running headless beside a SPAN port at another site,
// reporting here over mutual TLS. This display adds them, with a one-time
// token, watches whether each one is reporting, asks one to learn its site's
// baseline, and cuts one off for good.
//
// A token is a credential and a revoke cannot be undone, so both go like a
// scan: the engine answers 428 with what it would do, the operator reads it
// and confirms, and the engine audits it. A sensor's name, hostname and
// errors are its own words: text, and nothing else.

import { del, get, on, post } from "../api.js";
import { ago, confirm, count, dateTime, empty, field, h, plural, problem, replace, select, toast } from "../dom.js";

const DAY = 86400;
const RENEW_DAYS = 60; // a sensor asks for a new certificate this close to its end

// A note about a sensor's certificate, only when there is something to know.
function certificateNote(s) {
  if (s.state === "revoked") return null;
  if (s.renewal) {
    return h("div", { class: "muted" }, `Certificate renewed ${dateTime(s.renewal.at)} UTC. The new one, valid until ${dateTime(s.renewal.expires)} UTC, takes over at the sensor's next link.`);
  }
  if (!s.cert_expires) return null;
  const left = s.cert_expires - Date.now() / 1000;
  if (left > RENEW_DAYS * DAY) return null;
  if (left <= 0) return h("div", { class: "error-text" }, `Its certificate ended ${dateTime(s.cert_expires)} UTC: the sensor cannot connect until it is enrolled again.`);
  if (left <= 30 * DAY) {
    return h("div", { class: "error-text" }, `Its certificate ends ${dateTime(s.cert_expires)} UTC and has not been renewed. A sensor renews it on its own when it reports: check that it runs and reaches the console, or enroll it again.`);
  }
  return h("div", { class: "muted" }, `Its certificate ends ${dateTime(s.cert_expires)} UTC; the sensor asks for a new one when it next reports.`);
}

// A redraw replaces the rows: the button that had the focus gets it back, by its key.
function keepingFocus(container, draw) {
  const key = container.contains(document.activeElement) ? document.activeElement.dataset.focus : undefined;
  draw();
  if (key) container.querySelector(`[data-focus="${CSS.escape(key)}"]`)?.focus();
}

const STATE = {
  connected: ["●", "Connected", "Reporting now."],
  waiting: ["◌", "Not yet connected", "Enrolled, but it has not reported yet: start pyscan sensor run on it."],
  offline: ["◇", "Offline", "Not reporting: what it finds waits in its spool until the link is back."],
  revoked: ["⊘", "Revoked", "Cut off: the console refuses its certificate."],
};

// Health, worst first: what an operator looks at in a fleet.
const HEALTH = {
  silent: ["✕", "Silent", 0],
  degraded: ["▲", "Degraded", 1],
  ok: ["✓", "OK", 2],
  waiting: ["◌", "Waiting", 3],
  revoked: ["⊘", "Revoked", 4],
};

function healthBadge(s) {
  const [shape, word] = HEALTH[s.health] ?? ["?", s.health ?? ""];
  return h("span", { class: `sensor-health ${s.health ?? ""}`, title: (s.health_reasons ?? []).join("; ") || word },
    h("span", { class: "sensor-shape", "aria-hidden": "true" }, shape), word);
}

const ACTIONS = [
  ["restart", "Restart the capture"],
  ["filter", "Change the capture filter"],
  ["pause", "Pause the capture"],
  ["resume", "Resume the capture"],
  ["rotate", "Give it a new certificate now"],
];

function stateBadge(state) {
  const [shape, word, hint] = STATE[state] ?? ["?", state, ""];
  return h("span", { class: `sensor-state ${state}`, title: hint },
    h("span", { class: "sensor-shape", "aria-hidden": "true" }, shape), word);
}

function duration(seconds) {
  if (seconds < 120) return plural(seconds, "second");
  // Whole hours read as hours; 90 minutes stays 90 minutes rather than "2 hours".
  if (seconds < 3600 || (seconds < 36000 && seconds % 3600)) return plural(Math.round(seconds / 60), "minute");
  if (seconds < 172800) return plural(Math.round(seconds / 3600), "hour");
  return plural(Math.round(seconds / 86400), "day");
}

// Post once unconfirmed; the engine answers 428 with its plan. Resolves to the
// answer, or null when the operator says no.
async function confirmed(path, body, ask) {
  try {
    return await post(path, { ...body, confirmed: false });
  } catch (error) {
    if (error.status !== 428 || !error.body?.plan) throw error;
    if (!(await ask(error.body.plan))) return null;
    return post(path, { ...body, confirmed: true });
  }
}

async function copy(text, node) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied the command.");
  } catch {
    // No clipboard here (an embedded window may refuse it): select it for Ctrl+C instead.
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    node.focus();
    toast("The clipboard is not available here: the command is selected, press Ctrl+C to copy it.", "problem");
  }
}

export default {
  id: "sensors",
  title: "Sensors",
  mount(root, { navigate }) {
    const view = { data: null, sites: [] };
    const offs = [];

    const figures = h("div", { class: "figures" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Sensors"),
        h("p", {}, "pyscan without a screen, beside a SPAN port at another site, reporting here over mutual TLS. A sensor only listens: it sends nothing to the network it watches.")),
      figures));

    const body = h("div");
    root.append(body);

    // -- the parts, built once and filled by draw() ------------------------------
    const list = h("div");
    const tally = h("span", { class: "muted" });
    const siteFilter = h("select", { id: "fleet-site", class: "small-select", "aria-label": "Show the sensors of" });
    const sortBy = select([["health", "Worst health first"], ["name", "By site and name"]], "health", { id: "fleet-sort", class: "small-select", "aria-label": "Order the sensors" });
    const fleetBar = h("div", { class: "row" }, siteFilter, sortBy);
    const pending = h("div");
    const listener = h("div");
    const name = h("input", { id: "sensor-name", maxlength: "64", placeholder: "e.g. line-2-span", autocomplete: "off", spellcheck: "false" });
    const site = h("input", { id: "sensor-site", maxlength: "64", placeholder: "e.g. plant-north", autocomplete: "off", spellcheck: "false", list: "sensor-sites" });
    const siteList = h("datalist", { id: "sensor-sites" });
    const issue = h("button", { type: "button", class: "primary" }, "Issue an enrollment token");
    const issued = h("div", { "aria-live": "polite" });

    const layout = h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "sensors-list" },
          h("div", { class: "plate-head" }, h("h3", { id: "sensors-list" }, "Sensors"), tally), fleetBar, list),
        h("section", { class: "plate", "aria-labelledby": "sensors-pending" },
          h("div", { class: "plate-head" }, h("h3", { id: "sensors-pending" }, "Tokens waiting to be used"),
            h("span", { class: "muted" }, "Each works once, within an hour")),
          pending)),
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "sensors-add", "data-needs": "manage" },
          h("div", { class: "plate-head" }, h("h3", { id: "sensors-add" }, "Add a sensor")),
          h("div", { class: "stack" },
            field("Sensor name", name, "Letters, digits, dot, dash and underscore"),
            field("Site", site, "Its alarms, inventory and baseline are kept under this site"),
            siteList,
            h("div", { class: "row" }, issue),
            issued)),
        h("section", { class: "plate", "aria-labelledby": "sensors-listener" },
          h("div", { class: "plate-head" }, h("h3", { id: "sensors-listener" }, "The link")), listener)));

    // -- drawing --------------------------------------------------------------------
    function drawFigures() {
      const sensors = (view.data?.sensors ?? []).filter((s) => s.state !== "revoked");
      const connected = sensors.filter((s) => s.state === "connected").length;
      const remote = view.sites.filter((s) => !s.local).length;
      replace(figures,
        h("div", {}, h("span", { class: "figure" }, count(sensors.length)), h("span", { class: "label" }, "Enrolled")),
        h("div", {}, h("span", { class: "figure" }, count(connected)), h("span", { class: "label" }, "Reporting")),
        h("div", {}, h("span", { class: "figure" }, count(sensors.filter((s) => s.health === "silent" || s.health === "degraded").length)), h("span", { class: "label" }, "Need a look")),
        h("div", {}, h("span", { class: "figure" }, count(remote)), h("span", { class: "label" }, remote === 1 ? "Other site" : "Other sites")));
    }

    function disabled() {
      replace(figures);
      replace(body, h("section", { class: "plate", "aria-labelledby": "sensors-off" },
        h("div", { class: "plate-head" }, h("h3", { id: "sensors-off" }, "This console takes no sensors")),
        h("p", {}, "Start it with --sensors and the port sensors should connect to. They reach it there over mutual TLS; browsers keep using the console's own address."),
        h("pre", { class: "line-sent", tabindex: "0", "aria-label": "Commands that start a console taking sensors" },
          "pyscan server --host 10.10.50.20 --allow-host pyscan.plant.example --sensors 8765\n",
          "pyscan desktop --sensors 0.0.0.0:8765 --sensor-address 10.10.50.20"),
        h("p", { class: "hint spaced" }, "A port alone listens on the console's own address; --sensor-address is the name or address the sensors will use, when it differs.")));
    }

    function activity(s) {
      if (s.state === "revoked") return `Revoked ${dateTime(s.revoked_at)} UTC${s.revoked_by ? ` by ${s.revoked_by}` : ""}`;
      if (s.state === "waiting") return `Enrolled ${dateTime(s.enrolled_at)} UTC`;
      if (s.state === "connected") return s.learning !== null && s.learning !== undefined
        ? `Learning, ${duration(s.learning)} left`
        : s.capturing ? "Watching" : "Connected, not capturing";
      return `Last heard ${ago(s.last_seen)}`;
    }

    // Rows stay put between updates. A sensor reports several times a second, and
    // rebuilding its row would pull the button from under the operator's pointer:
    // a row is rebuilt only when it changes state, and its figures change in place.
    const rows = new Map(); // sensor id -> its row
    let rowKey = "";
    const tokenExpiry = new Map(); // enrollment id -> its "Expires" cell
    let tokenKey = "";

    function sensorRow(first) {
      const about = `sensor-${first.id}-name`;
      const row = { sensor: first, shape: null };
      const stateCell = h("td");
      const healthCell = h("td");
      const activityCell = h("td");
      const framesCell = h("td", { class: "num" });
      const alarmsCell = h("td", { class: "num" });
      const waitingCell = h("td", { class: "num" });
      const actionsCell = h("td", { class: "row-actions" });
      const notesCell = h("td", { colspan: "8" });
      const alarmsButton = h("button", { type: "button", class: "quiet", dataset: { focus: `alarms-${first.id}` },
        onclick: () => navigate("monitor", { site: row.sensor.site }) });
      row.nodes = [
        h("tr", {}, stateCell, healthCell,
          h("td", {}, h("span", { class: "alarm-route", id: about }, first.name), first.hostname ? h("div", { class: "hint" }, first.hostname) : null),
          h("td", {}, first.site), activityCell, framesCell, alarmsCell, waitingCell, actionsCell),
        h("tr", { class: "detail-row", hidden: true }, h("td", {}), notesCell),
      ];
      row.update = (s) => {
        row.sensor = s;
        const live = s.state === "connected";
        if (row.shape !== s.state) {
          row.shape = s.state;
          row.nodes[0].className = s.state === "revoked" ? "retired" : "";
          replace(stateCell, stateBadge(s.state));
          replace(actionsCell, s.state === "revoked" ? null : [
            live ? h("button", { type: "button", class: "small", "aria-describedby": about, dataset: { focus: `learn-${s.id}`, needs: "configure" }, onclick: (event) => learn(row.sensor, event.currentTarget) }, "Learn") : null,
            live ? h("button", { type: "button", class: "small quiet", "aria-describedby": about, dataset: { focus: `control-${s.id}`, needs: "manage" }, onclick: (event) => control(row.sensor, event.currentTarget) }, "Control") : null,
            h("button", { type: "button", class: "small quiet", "aria-describedby": about, dataset: { focus: `revoke-${s.id}`, needs: "manage" }, onclick: (event) => revoke(row.sensor, event.currentTarget) }, "Revoke"),
          ]);
        }
        replace(healthCell, healthBadge(s));
        activityCell.textContent = activity(s);
        framesCell.textContent = count(s.frames);
        if (s.alerts) {
          alarmsButton.textContent = count(s.alerts);
          alarmsButton.title = `Show the alarms from site ${s.site}`;
          if (!alarmsCell.contains(alarmsButton)) replace(alarmsCell, alarmsButton);
        } else {
          alarmsCell.textContent = "0";
        }
        waitingCell.textContent = count(s.spooled);
        waitingCell.classList.toggle("error-text", Boolean(s.spooled && !live));
        const notes = [
          s.error ? h("div", { class: "error-text" }, s.error) : null,
          s.dropped ? h("div", { class: "error-text" }, `Its spool filled up while the link was down: ${plural(s.dropped, "older item")} dropped.`) : null,
          s.rejected ? h("div", { class: "error-text" }, `${plural(s.rejected, "item")} it sent failed the console's checks and were not kept.`) : null,
          live && s.source ? h("div", { class: "muted" }, `Watching ${s.source}${s.remote ? `, from ${s.remote}` : ""}${s.software ? `, pyscan ${s.software}` : ""}`) : null,
          certificateNote(s),
          (s.health === "silent" || s.health === "degraded") && s.health_reasons?.length
            ? h("div", { class: "error-text" }, `${HEALTH[s.health][1]}: ${s.health_reasons.join("; ")}.`) : null,
          s.bpf ? h("div", { class: "muted" }, `Capture filter: ${s.bpf}`) : null,
          s.capture_dropped ? h("div", { class: "muted" }, `The capture lost ${plural(s.capture_dropped, "frame")}.`) : null,
          !live && s.software ? h("div", { class: "muted" }, `pyscan ${s.software}`) : null,
          s.last_command ? h("div", { class: s.last_command.ok === false ? "error-text" : "muted" },
            `Asked to ${s.last_command.action} by ${s.last_command.by} ${ago(s.last_command.at)}: `
            + (s.last_command.ok === null ? "waiting for the sensor's answer" : s.last_command.ok ? "done" : (s.last_command.error ?? "it could not"))) : null,
        ].filter(Boolean);
        replace(notesCell, notes);
        row.nodes[1].hidden = !notes.length;
      };
      return row;
    }

    function fleet() {
      const sites = [...new Set(view.data.sensors.map((s) => s.site))].sort();
      const chosen = sites.includes(siteFilter.value) ? siteFilter.value : "";
      replace(siteFilter, select([["", "Every site"], ...sites.map((x) => [x, x])], chosen).childNodes);
      siteFilter.value = chosen;
      siteFilter.hidden = sites.length < 2;
      const shown = view.data.sensors.filter((s) => !chosen || s.site === chosen);
      const byName = (a, b) => a.site.localeCompare(b.site) || a.name.localeCompare(b.name);
      return sortBy.value === "health"
        ? [...shown].sort((a, b) => ((HEALTH[a.health]?.[2] ?? 9) - (HEALTH[b.health]?.[2] ?? 9)) || byName(a, b))
        : [...shown].sort(byName);
    }

    function drawList() {
      const sensors = fleet();
      const live = sensors.filter((s) => s.state !== "revoked").length;
      tally.textContent = sensors.length ? plural(live, "sensor") : "";
      if (!sensors.length) {
        rows.clear();
        rowKey = "";
        replace(list, empty("No sensor yet",
          "Add one: the console issues a token, and pyscan sensor enroll on the sensor's machine uses it once to get its certificate."));
        return;
      }
      const key = sensors.map((s) => s.id).join(",");
      if (key !== rowKey) {
        rowKey = key;
        const kept = sensors.map((s) => [s.id, rows.get(s.id) ?? sensorRow(s)]);
        rows.clear();
        kept.forEach(([id, row]) => rows.set(id, row));
        replace(list, h("div", { class: "table-wrap" }, h("table", {},
          h("caption", { class: "visually-hidden" }, "Sensors"),
          h("thead", {}, h("tr", {}, ["State", "Health", "Sensor", "Site", "Activity", "Frames", "Alarms", "Waiting", ""].map((label, i) =>
            h("th", { scope: "col", class: i >= 5 && i <= 7 ? "num" : "", title: label === "Waiting" ? "Items waiting in the sensor's spool" : undefined }, label)))),
          h("tbody", {}, kept.map(([, row]) => row.nodes)))));
      }
      for (const s of sensors) rows.get(s.id).update(s);
    }

    function drawPending() {
      const tokens = view.data.pending;
      if (!tokens.length) {
        tokenKey = "";
        replace(pending, h("p", { class: "muted" }, "None. A token is listed here from the moment it is issued until it is used, cancelled or an hour old."));
        return;
      }
      const key = tokens.map((t) => t.id).join(",");
      if (key !== tokenKey) {
        tokenKey = key;
        tokenExpiry.clear();
        replace(pending, h("div", { class: "table-wrap" }, h("table", {},
          h("caption", { class: "visually-hidden" }, "Enrollment tokens waiting to be used"),
          h("thead", {}, h("tr", {}, ["Sensor", "Site", "Issued", "Expires", ""].map((label) => h("th", { scope: "col" }, label)))),
          h("tbody", {}, tokens.map((t) => {
            const expires = h("td");
            tokenExpiry.set(t.id, expires);
            return h("tr", {},
              h("td", {}, h("span", { class: "alarm-route" }, t.name)),
              h("td", {}, t.site),
              h("td", {}, `${dateTime(t.created_at)} UTC by ${t.created_by}`),
              expires,
              h("td", { class: "row-actions" },
                h("button", { type: "button", class: "small quiet", dataset: { focus: `cancel-${t.id}`, needs: "manage" }, "aria-label": `Cancel the token for ${t.name} at ${t.site}`, onclick: () => cancel(t) }, "Cancel")));
          })))));
      }
      for (const t of tokens) tokenExpiry.get(t.id).textContent = `in ${duration(Math.max(0, Math.round(t.expires_at - Date.now() / 1000)))}`;
    }

    function drawListener() {
      const d = view.data;
      replace(listener,
        h("dl", { class: "facts" },
          h("dt", {}, "Sensors connect to"), h("dd", { class: "mono" }, d.listening),
          h("dt", {}, "Console certificate"), h("dd", {}, h("span", { class: "mono" }, d.fingerprint), h("div", { class: "hint" }, "SHA-256 fingerprint. Every token carries it, and a sensor enrolls only with the console that has it.")),
          h("dt", {}, "Valid until"), h("dd", {}, `${dateTime(d.console_expires)} UTC`, h("div", { class: "hint" }, `Renewed on its own from ${RENEW_DAYS} days before. Sensors trust the console's CA, valid until ${dateTime(d.ca_expires)} UTC, so they notice nothing.`))),
        h("p", { class: "hint spaced" }, "Each sensor makes its own key, which never leaves it; the console signs a certificate for it, and a new one from 60 days before it ends, over the sensor's own link. A revoked sensor is refused at once and for good."),
        h("p", { class: "hint spaced" }, "While the link is down a sensor keeps everything in a spool on its disk, and sends it when the link is back. Nothing is lost unless the spool fills."));
    }

    function drawSites() {
      replace(siteList, view.sites.map((s) => h("option", { value: s.name })));
      if (!site.value) site.placeholder = view.sites.find((s) => !s.local)?.name ?? "e.g. plant-north";
    }

    function draw() {
      if (!view.data) return;
      if (!view.data.enabled) {
        disabled();
        return;
      }
      if (!body.contains(layout)) replace(body, layout);
      drawFigures();
      keepingFocus(list, drawList);
      keepingFocus(pending, drawPending);
      drawListener();
      drawSites();
    }

    async function load() {
      try {
        const [data, sites] = await Promise.all([get("/sensors"), get("/sites")]);
        view.data = data;
        view.sites = sites;
      } catch (error) {
        problem(error);
        return;
      }
      draw();
    }

    // -- adding a sensor ---------------------------------------------------------------
    function askEnroll(plan) {
      return confirm({
        title: `Issue a token for ${plan.name} at ${plan.site}?`,
        body: [
          h("p", {}, "The token lets one machine enroll as this sensor, once, within the hour. It is shown here once."),
          h("dl", { class: "facts" },
            h("dt", {}, "Sensor"), h("dd", {}, plan.name),
            h("dt", {}, "Site"), h("dd", {}, plan.site),
            h("dt", {}, "Connects to"), h("dd", { class: "mono" }, plan.console),
            h("dt", {}, "Valid for"), h("dd", {}, `${duration(plan.expires_in)}, one enrollment`)),
          h("div", { class: "caution", role: "note" },
            h("strong", {}, "The token is a credential. "),
            "Whoever holds it can add a sensor that reports alarms to this console. Give it only to the sensor's machine, over a channel you trust, and cancel it if it goes astray."),
          h("p", { class: "hint" }, "The audit log records who issued it, and when."),
        ],
        confirmLabel: "Issue the token",
      });
    }

    function showToken(answer) {
      const command = h("pre", { class: "line-sent", tabindex: "0" }, answer.command);
      const enrollment = answer.enrollment;
      replace(issued, h("div", { class: "stack spaced" },
        h("p", {}, h("strong", {}, `Token for ${enrollment.name} at ${enrollment.site}. `), "Run this on the sensor's machine:"),
        command,
        h("div", { class: "row" },
          h("button", { type: "button", onclick: () => copy(answer.command, command) }, "Copy the command"),
          h("button", { type: "button", class: "quiet", onclick: () => replace(issued) }, "Done, hide it")),
        h("p", { class: "hint" }, "Shown once: the console keeps only a hash of it. Then start it with pyscan sensor run --iface INTERFACE.")));
      command.focus();
    }

    issue.addEventListener("click", async () => {
      for (const input of [name, site]) input.removeAttribute("aria-invalid");
      const wanted = { name: name.value.trim(), site: site.value.trim() };
      const missing = !wanted.name ? name : !wanted.site ? site : null;
      if (missing) {
        missing.setAttribute("aria-invalid", "true");
        missing.focus();
        toast(missing === name ? "Name the sensor first, e.g. line-2-span." : "Name its site first, e.g. plant-north.", "problem");
        return;
      }
      issue.disabled = true;
      try {
        const answer = await confirmed("/sensors/enroll", wanted, askEnroll);
        if (answer) {
          name.value = "";
          showToken(answer);
          await load();
        }
      } catch (error) {
        problem(error);
      } finally {
        issue.disabled = false;
      }
    });

    async function cancel(token) {
      try {
        await del(`/sensors/enrollments/${token.id}`);
        toast(`Cancelled the token for ${token.name} at ${token.site}.`);
        await load();
      } catch (error) {
        problem(error);
      }
    }

    // -- one sensor --------------------------------------------------------------------
    async function control(sensor, button) {
      const action = select(ACTIONS, "restart", { id: "control-action" });
      const bpf = h("input", { id: "control-bpf", maxlength: "500", spellcheck: "false", autocomplete: "off", value: sensor.bpf ?? "", placeholder: "e.g. tcp port 502 or udp port 20000" });
      const bpfField = field("Capture filter (BPF)", bpf, "Empty captures everything. The sensor keeps its old filter if libpcap refuses the new one.");
      const showBpf = () => { bpfField.hidden = action.value !== "filter"; };
      action.addEventListener("change", showBpf);
      showBpf();
      const chosen = await confirm({
        title: `Control ${sensor.name}`,
        body: h("div", { class: "stack" }, h("label", { class: "field" }, h("span", {}, "Ask the sensor to"), action), bpfField,
          h("p", { class: "hint" }, "The order goes over the sensor's own link. You confirm it on the next step, and the audit log records it and the sensor's answer.")),
        confirmLabel: "Next",
      });
      if (!chosen) return;
      button.disabled = true;
      try {
        const done = await confirmed(`/sensors/${sensor.id}/command`, { action: action.value, bpf: action.value === "filter" ? bpf.value.trim() : null }, (plan) => confirm({
          title: `${plan.words}?`,
          body: [
            h("p", {}, `Sensor ${plan.sensor} at site ${plan.site}.`),
            plan.what === "filter" ? h("p", {}, `From ${plan.current_bpf || "everything"} to ${plan.bpf || "everything"}.`) : null,
            plan.what === "pause" ? h("p", { class: "error-text" }, "Nothing on its wire is watched until you resume it.") : null,
            h("p", { class: "hint" }, "The audit log records who asked, and what the sensor answered."),
          ],
          confirmLabel: ACTIONS.find(([key]) => key === plan.what)?.[1] ?? "Send",
        }));
        if (done) {
          toast(`Asked ${sensor.name} to ${done.action}.`);
          await load();
        }
      } catch (error) {
        problem(error);
      } finally {
        button.disabled = false;
      }
    }

    async function revoke(sensor, button) {
      button.disabled = true;
      try {
        const done = await confirmed(`/sensors/${sensor.id}/revoke`, {}, (plan) => confirm({
          title: `Revoke ${plan.sensor} at ${plan.site}?`,
          body: [
            h("p", {}, plan.connected
              ? "The console closes its link now and refuses its certificate from then on."
              : "The console refuses its certificate from now on."),
            h("p", {}, "This cannot be undone. To bring the machine back, add it again with a new token. Its alarms, inventory and baseline stay."),
            h("p", { class: "hint" }, "The audit log records who revoked it, and when."),
          ],
          confirmLabel: `Revoke ${plan.sensor}`,
        }));
        if (done) {
          toast(`Revoked ${done.name} at ${done.site}.`);
          await load();
        }
      } catch (error) {
        problem(error);
      } finally {
        button.disabled = false;
      }
    }

    async function learn(sensor, button) {
      const minutes = h("input", { type: "number", min: "1", max: "10080", value: "60", class: "count-input", "aria-label": "Minutes" });
      const note = h("input", { maxlength: "500", placeholder: "e.g. Night shift, no maintenance", autocomplete: "off", "aria-label": "Note" });
      const yes = await confirm({
        title: `Learn site ${sensor.site} on ${sensor.name}?`,
        body: [
          h("p", {}, `The sensor learns from its own wire for the time you give, and the console keeps what it learned as the next baseline version for site ${sensor.site}. Its sensors then watch against it.`),
          h("div", { class: "row" }, field("Minutes", minutes), h("div", { class: "spacer" }, field("Note", note))),
          h("p", { class: "hint" }, "Learn from a stretch with no maintenance in it: everything it holds becomes normal. Learning only listens; it sends nothing."),
        ],
        confirmLabel: "Start learning",
      });
      if (!yes) return;
      const value = Number(minutes.value);
      if (!Number.isInteger(value) || value < 1 || value > 10080) {
        toast("A sensor learns for between 1 minute and 7 days (10080 minutes).", "problem");
        return;
      }
      button.disabled = true;
      try {
        await post(`/sensors/${sensor.id}/learn`, { seconds: value * 60, note: note.value.trim() });
        toast(`${sensor.name} is learning for ${duration(value * 60)}.`);
        await load();
      } catch (error) {
        problem(error);
      } finally {
        button.disabled = false;
      }
    }

    // -- live ------------------------------------------------------------------------
    // Heartbeats and batches come in bursts: one reload per burst.
    let timer = null;
    const later = () => {
      if (timer) return;
      timer = setTimeout(() => {
        timer = null;
        load();
      }, 1000);
    };
    siteFilter.addEventListener("change", () => { rowKey = ""; drawList(); });
    sortBy.addEventListener("change", () => { rowKey = ""; drawList(); });
    offs.push(
      on("sensors", later),
      on("run", (event) => {
        if (event.kind === "sensor") later();
      }),
      on("run.progress", (event) => {
        if (event.kind === "sensor") later();
      }),
      on("sensor.learned", (event) => {
        toast(`${event.name} learned version ${event.version} of site ${event.site}'s baseline.`);
        later();
      }),
      on("resync", later),
      () => clearTimeout(timer),
    );
    // "Last heard 3 min ago" and the tokens' expiry move on their own.
    const tick = setInterval(draw, 15000);
    offs.push(() => clearInterval(tick));

    load();
    return () => offs.forEach((off) => off());
  },
};
