// SIEM: where alarms go after they light the banner. Each destination is a
// syslog collector (UDP or TCP) or, on the desktop, a file; the test sends
// one sample event and shows the exact line that left.

import { del, get, on, patch, post } from "../api.js";
import { ago, confirm, count, empty, field, h, problem, replace, select, toast } from "../dom.js";

const FORMAT = { cef: "CEF", json: "JSON" };
const OUTCOME = {
  delivered: "Delivered: the collector or the file took it.",
  sent: "Sent over UDP with no error. UDP cannot confirm delivery: check that the event arrived in your SIEM.",
  failed: "Not sent",
};

export default {
  id: "siem",
  title: "SIEM",
  mount(root) {
    const view = { destinations: [], summary: null, filesAllowed: false };
    const offs = [];

    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "SIEM forwarding"),
        h("p", {}, "Every alarm the monitor raises is also sent to the SIEM your SOC already runs, as CEF or as JSON with ECS field names, over syslog."))));

    const list = h("div");
    const url = h("input", { id: "siem-url", class: "mono", placeholder: "udp://siem.example:514", autocomplete: "off", spellcheck: "false" });
    const format = select([["", "Automatic"], ["cef", "CEF"], ["json", "JSON"]], "", { id: "siem-format" });
    const test = h("button", { type: "button" }, "Send a test event");
    const add = h("button", { type: "button", class: "primary" }, "Add destination");
    const urlHint = h("span", { class: "hint" });
    const result = h("div", { "aria-live": "polite" });
    const about = h("div");

    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "siem-list" },
          h("div", { class: "plate-head" }, h("h3", { id: "siem-list" }, "Destinations")), list),
        h("section", { class: "plate", "aria-labelledby": "siem-add", "data-needs": "configure" },
          h("div", { class: "plate-head" }, h("h3", { id: "siem-add" }, "Add or test a destination")),
          h("div", { class: "row top" },
            h("label", { class: "field spacer" }, h("span", {}, "Destination"), url, urlHint),
            field("Format", format, "Automatic: CEF, or JSON for a .json file")),
          h("div", { class: "row spaced" }, test, add),
          result)),
      h("section", { class: "plate", "aria-labelledby": "siem-about" },
        h("div", { class: "plate-head" }, h("h3", { id: "siem-about" }, "The link")), about)));

    // -- the destinations ------------------------------------------------------------
    function stateCell(d) {
      if (!d.enabled) return h("span", { class: "muted" }, "Paused");
      if (d.state === "Failing") return h("span", { class: "error-text" }, "Failing");
      return d.state;
    }

    function drawList() {
      if (!view.destinations.length) {
        replace(list, empty("No destination yet", "Add a syslog collector below. Send a test event first to see exactly what your SIEM will receive."));
        return;
      }
      replace(list, h("div", { class: "table-wrap" }, h("table", {},
        h("caption", { class: "visually-hidden" }, "SIEM destinations"),
        h("thead", {}, h("tr", {}, ["Destination", "Format", "State", "Sent", "Failed", "Queued", "Last sent", ""].map((label, i) =>
          h("th", { scope: "col", class: i >= 3 && i <= 5 ? "num" : "" }, label)))),
        h("tbody", {}, view.destinations.map((d) => [
          h("tr", {},
            h("td", { class: "mono" }, d.url),
            h("td", {}, FORMAT[d.format] ?? d.format),
            h("td", {}, stateCell(d)),
            h("td", { class: "num" }, count(d.sent)),
            h("td", { class: `num ${d.failed ? "error-text" : ""}` }, count(d.failed)),
            h("td", { class: "num" }, count(d.pending)),
            h("td", {}, d.last_sent ? ago(d.last_sent) : "Never"),
            h("td", { class: "row-actions" },
              h("button", { type: "button", class: "small", "data-needs": "configure", onclick: () => setEnabled(d, !d.enabled) }, d.enabled ? "Pause" : "Resume"),
              h("button", { type: "button", class: "small quiet", "data-needs": "configure", onclick: () => remove(d) }, "Remove"))),
          d.last_error
            ? h("tr", { class: "detail-row" }, h("td", { colspan: "8", class: "error-text" }, d.last_error))
            : null,
        ])))));
    }

    function drawAbout() {
      const s = view.summary;
      if (!s) return;
      replace(about,
        h("dl", { class: "facts" },
          h("dt", {}, "State"), h("dd", { class: s.state === "Failing" ? "error-text" : "" }, s.state === "Off" ? "Off: no destination is enabled" : s.state),
          h("dt", {}, "Sent"), h("dd", {}, count(s.sent)),
          h("dt", {}, "Failed"), h("dd", { class: s.failed ? "error-text" : "" }, count(s.failed))),
        h("p", { class: "hint spaced" }, "A SIEM that is down costs a counter, never detection: each destination has its own queue and sender."),
        h("p", { class: "hint spaced" }, "CEF lines carry the ATT&CK technique and tactic and the recommended action; JSON uses ECS field names."));
    }

    async function load() {
      try {
        const data = await get("/siem");
        view.destinations = data.destinations;
        view.summary = data.summary;
        view.filesAllowed = data.files_allowed;
      } catch (error) {
        problem(error);
        return;
      }
      urlHint.textContent = view.filesAllowed
        ? "udp://host:514, tcp://host:6514, or a file path on this computer"
        : "udp://host:514 or tcp://host:6514";
      drawList();
      drawAbout();
    }

    async function setEnabled(d, enabled) {
      try {
        await patch(`/siem/destinations/${d.id}`, { enabled });
        toast(enabled ? `Forwarding to ${d.url} again.` : `Paused forwarding to ${d.url}.`);
        await load();
      } catch (error) {
        problem(error);
      }
    }

    async function remove(d) {
      const yes = await confirm({
        title: `Stop forwarding to ${d.url}?`,
        body: h("p", {}, "Alarms raised from now on are no longer sent there. Alarms already sent stay in your SIEM."),
        confirmLabel: "Remove the destination",
      });
      if (!yes) return;
      try {
        await del(`/siem/destinations/${d.id}`);
        toast(`Removed ${d.url}.`);
        await load();
      } catch (error) {
        problem(error);
      }
    }

    // -- adding and testing -----------------------------------------------------------
    const body = () => ({ url: url.value.trim(), format: format.value || null });

    function checkUrl() {
      url.removeAttribute("aria-invalid");
      if (url.value.trim()) return true;
      url.setAttribute("aria-invalid", "true");
      url.focus();
      toast("Give a destination, e.g. udp://siem.example:514.", "problem");
      return false;
    }

    test.addEventListener("click", async () => {
      if (!checkUrl()) return;
      test.disabled = true;
      replace(result, h("p", { class: "muted spaced" }, "Sending a sample event"));
      try {
        const r = await post("/siem/test", body());
        replace(result,
          h("div", { class: "spaced stack" },
            h("p", { class: r.outcome === "failed" ? "error-text" : "" },
              h("strong", {}, `${r.destination}, ${FORMAT[r.format] ?? r.format}. `), OUTCOME[r.outcome] ?? r.outcome,
              r.outcome === "failed" ? `: ${r.error ?? "no reason given"}` : ""),
            h("div", {}, h("span", { class: "hint" }, "The exact line that was sent"),
              h("pre", { class: "line-sent", tabindex: "0" }, r.line))));
      } catch (error) {
        replace(result);
        problem(error);
      } finally {
        test.disabled = false;
      }
    });

    add.addEventListener("click", async () => {
      if (!checkUrl()) return;
      add.disabled = true;
      try {
        const entry = await post("/siem/destinations", body());
        toast(`Forwarding alarms to ${entry.url} as ${FORMAT[entry.format] ?? entry.format}.`);
        url.value = "";
        replace(result);
        await load();
      } catch (error) {
        problem(error);
      } finally {
        add.disabled = false;
      }
    });

    offs.push(
      on("siem", (data) => {
        view.destinations = data.destinations;
        view.summary = data.summary;
        drawList();
        drawAbout();
      }),
      on("resync", load),
    );

    load();
    return () => offs.forEach((off) => off());
  },
};
