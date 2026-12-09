// Vulnerabilities: which published advisories name a device of the inventory.
//
// pyscan fetches nothing: the NVD's CVE feeds and CISA's catalog of known
// exploited vulnerabilities are carried in as files and imported here or with
// `pyscan cve import`. Each match says what it rests on: "Affected" when the
// device's firmware is in the advisory's range (or every version is), "Check
// firmware" when the firmware is not known. A feed is someone else's file, so
// everything from it goes in as text, and only http(s) references become links.

import { createTask } from "../tasks.js";
import { get, on, post, query, request } from "../api.js";
import { bytes, count, dateTime, empty, h, plural, problem, replace, segmented, table, toast } from "../dom.js";
import { sitePicker } from "../sites.js";

const FILTERS = [["", "Every match"], ["exploited", "Known exploited"], ["affected", "Affected"]];
const BAND = { CRITICAL: "CRITICAL", HIGH: "HIGH", MEDIUM: "MEDIUM", LOW: "INFO", NONE: "INFO" };
const SHAPE = { CRITICAL: "◆", HIGH: "▲", MEDIUM: "▼", INFO: "○" };
const MAX_UPLOAD = 512 * 1024 * 1024;

export function scoreText(score, severity) {
  if (score === null || score === undefined) return h("span", { class: "muted" }, "No score");
  const band = BAND[severity] ?? "INFO";
  const word = severity ? severity.charAt(0) + severity.slice(1).toLowerCase() : "";
  return h("span", { class: `sevtext ${band}`, title: `CVSS base score ${score.toFixed(1)}, ${word.toLowerCase()}` },
    `${SHAPE[band]} ${score.toFixed(1)} ${word}`);
}

export function exploitedTag(due) {
  return h("span", { class: "tag exploited", title: "Listed by CISA as exploited in attacks" },
    due ? `Exploited, act by ${due}` : "Exploited");
}

function confidenceText(match) {
  return match.confidence === "affected"
    ? h("span", {}, "Affected")
    : h("span", { class: "muted", title: "The firmware is not known: only someone at the device can tell" }, "Check firmware");
}

export default {
  id: "vulns",
  title: "Vulnerabilities",
  mount(root, { params, navigate }) {
    const view = { found: null, status: null, filter: "", selected: null, detail: null };
    const offs = [];
    const picker = sitePicker(() => {
      view.selected = null;
      load();
    });

    const figures = h("div", { class: "figures" });
    const fileInput = h("input", { type: "file", accept: ".json,.gz,application/json,application/gzip", hidden: true });
    const importButton = h("button", { type: "button", class: "primary", "data-needs": "configure" }, "Import a feed");
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("div", { class: "title-row" }, h("h1", {}, "Vulnerabilities"), picker.node),
        h("p", {}, "Published advisories that name a device of the inventory, from feeds carried in as files. Nothing here is fetched.")),
      h("div", { class: "display-actions" }, importButton, fileInput),
      figures));

    const find = h("input", { type: "search", placeholder: "Address, device, CVE", "aria-label": "Find a match", autocomplete: "off", value: params.get("address") ?? "" });
    const shown = h("span", { class: "muted" });
    const list = h("div");
    const filters = segmented(FILTERS, view.filter, (key) => {
      view.filter = key;
      drawList();
    }, "Show");
    const detail = h("div", { class: "stack" });
    const feeds = h("div");
    const devices = h("div");

    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "vulns-matches" },
          h("div", { class: "plate-head" }, h("h3", { id: "vulns-matches" }, "Matches"), shown),
          h("div", { class: "list-tools" }, filters, h("div", { class: "spacer" }, find)),
          list),
        h("section", { class: "plate", "aria-labelledby": "vulns-devices" },
          h("div", { class: "plate-head" }, h("h3", { id: "vulns-devices" }, "Devices checked"),
            h("span", { class: "muted" }, "Those that said what they are, and what they said")),
          devices)),
      h("div", { class: "stack" },
        detail,
        h("section", { class: "plate", "aria-labelledby": "vulns-feeds" },
          h("div", { class: "plate-head" }, h("h3", { id: "vulns-feeds" }, "Feeds on file")),
          feeds))));

    // -- drawing --------------------------------------------------------------------
    function drawFigures() {
      const found = view.found;
      const cves = new Set((found?.matches ?? []).map((m) => m.cve));
      replace(figures,
        h("div", {}, h("span", { class: "figure" }, count(found?.affected_devices ?? 0)), h("span", { class: "label" }, "Devices named")),
        h("div", {}, h("span", { class: "figure" }, count(cves.size)), h("span", { class: "label" }, "Advisories naming them")),
        h("div", {}, h("span", { class: `figure ${found?.exploited ? "error-text" : ""}` }, count(found?.exploited ?? 0)), h("span", { class: "label" }, "Known exploited")),
        h("div", {}, h("span", { class: "figure" }, count(view.status?.advisories ?? 0)), h("span", { class: "label" }, "Advisories on file")));
    }

    function visible() {
      const needle = find.value.trim().toLowerCase();
      return (view.found?.matches ?? []).filter((m) => {
        if (view.filter === "exploited" && !m.exploited) return false;
        if (view.filter === "affected" && m.confidence !== "affected") return false;
        if (!needle) return true;
        return [m.address, m.device, m.firmware, m.cve].filter(Boolean).join(" ").toLowerCase().includes(needle);
      });
    }

    const key = (m) => `${m.address} ${m.cve}`;

    function drawList() {
      const all = view.found?.matches ?? [];
      const rows = visible();
      shown.textContent = rows.length === all.length ? plural(all.length, "match", "matches") : `${count(rows.length)} of ${plural(all.length, "match", "matches")}`;
      if (!view.status?.advisories) {
        replace(list, empty("No advisories on file",
          "On a machine with internet access, download the NVD's CVE JSON 2.0 feeds and CISA's known exploited catalog, carry them in, and import them here or with pyscan cve import. The lab has a practice feed."));
        return;
      }
      if (!all.length) {
        replace(list, empty("No advisory names a device here",
          view.found?.devices.length
            ? (view.found.devices.length === 1
              ? "No advisory on file names the one device that said what it is, at its firmware."
              : `No advisory on file names any of the ${count(view.found.devices.length)} devices that said what they are, at their firmware.`)
            : "No device has said what it is yet. Replay a capture or watch the wire: Modbus, S7 and EtherNet/IP devices state their vendor, product and firmware."));
        return;
      }
      if (!rows.length) {
        replace(list, empty("Nothing matches", "Try another filter, or part of an address, a device or a CVE."));
        return;
      }
      replace(list, table(
        [
          { label: "Device", cell: (m) => [h("span", { class: "alarm-route" }, m.address), h("div", { class: "hint" }, m.device)] },
          { label: "Firmware", cell: (m) => m.firmware ?? h("span", { class: "muted" }, "Not known") },
          { label: "Advisory", cell: (m) => h("span", { class: "mono" }, m.cve), class: "nowrap" },
          { label: "Score", cell: (m) => scoreText(m.score, m.severity), class: "nowrap" },
          { label: "Exploited", cell: (m) => (m.exploited ? exploitedTag(m.due) : "-") },
          { label: "Match", cell: confidenceText },
        ],
        rows,
        {
          caption: "Advisories that name a device",
          selected: (m) => key(m) === view.selected,
          onSelect: (m) => {
            view.selected = key(m);
            drawList();
            showDetail(m);
          },
        },
      ));
      list.querySelector(".table-wrap")?.classList.add("scroll-tall");
    }

    function drawDevices() {
      const found = view.found;
      if (!found || (!found.devices.length && !found.unidentified)) {
        replace(devices, h("p", { class: "muted" }, "None in the inventory yet."));
        return;
      }
      replace(devices,
        found.devices.length ? table(
          [
            { label: "Address", cell: (d) => h("span", { class: "alarm-route" }, d.address) },
            { label: "Read as", cell: (d) => d.device },
            { label: "Firmware", cell: (d) => d.firmware ?? h("span", { class: "muted" }, "Not known") },
            { label: "Advisories", cell: (d) => count(d.advisories), num: true },
          ],
          found.devices,
          { caption: "Devices checked", onSelect: (d) => navigate("inventory", { address: d.address }) },
        ) : null,
        found.unidentified
          ? h("p", { class: "hint" }, `${plural(found.unidentified, "device")} in the inventory ${found.unidentified === 1 ? "has" : "have"} not said what ${found.unidentified === 1 ? "it is" : "they are"}, so no advisory can be matched to ${found.unidentified === 1 ? "it" : "them"}.`)
          : null);
    }

    function drawFeeds() {
      const status = view.status;
      if (!status) return;
      const facts = h("dl", { class: "facts" },
        h("dt", {}, "Advisories"), h("dd", {}, count(status.advisories)),
        h("dt", {}, "Known exploited"), h("dd", {}, status.catalog
          ? `${count(status.known_exploited)}, with CISA's catalog`
          : `${count(status.known_exploited)}; import CISA's catalog for its due dates and actions`));
      const imports = status.feeds.length
        ? table(
          [
            { label: "Imported (UTC)", cell: (f) => dateTime(f.imported_at), class: "nowrap" },
            { label: "File", cell: (f) => [f.name, h("div", { class: "hint" }, `by ${f.imported_by}`)] },
            { label: "Holds", cell: (f) => (f.kind === "kev" ? plural(f.items, "catalog entry", "catalog entries") : plural(f.items, "advisory", "advisories")) },
          ],
          status.feeds.slice(0, 8),
          { caption: "Feeds imported" },
        )
        : null;
      replace(feeds, facts, imports,
        h("p", { class: "hint" }, "Download on a machine with internet access: the NVD's CVE JSON 2.0 feeds (nvd.nist.gov, Data Feeds) and the Known Exploited Vulnerabilities catalog in JSON (cisa.gov). A newer revision of a CVE replaces an older one, whatever order the files come in."));
    }

    async function showDetail(match) {
      replace(detail, h("section", { class: "plate" }, h("p", { class: "muted" }, `Reading ${match.cve}...`)));
      let advisory;
      try {
        advisory = await get(`/advisories/${encodeURIComponent(match.cve)}`);
      } catch (error) {
        replace(detail, h("section", { class: "plate" }, h("p", { class: "error-text" }, error.message)));
        return;
      }
      if (`${match.address} ${match.cve}` !== view.selected) return; // another row was chosen meanwhile
      const links = advisory.references
        .filter((url) => /^https?:\/\//.test(url))
        .map((url) => h("li", {}, h("a", { href: url, target: "_blank", rel: "noreferrer noopener" }, url)));
      replace(detail, h("section", { class: "plate", "aria-labelledby": "vulns-advisory" },
        h("div", { class: "plate-head" }, h("h3", { id: "vulns-advisory", class: "mono" }, advisory.cve), scoreText(advisory.score, advisory.severity)),
        advisory.exploited
          ? h("div", { class: "exploited-note stack" },
            exploitedTag(advisory.kev_due),
            advisory.kev_name ? h("strong", {}, advisory.kev_name) : null,
            advisory.kev_action ? h("p", {}, advisory.kev_action) : null,
            h("p", { class: "hint" }, `Listed ${advisory.kev_added}${advisory.kev_ransomware === "Known" ? "; used in ransomware campaigns" : ""}.`))
          : null,
        h("p", {}, advisory.summary || "The advisory gives no description."),
        h("dl", { class: "facts" },
          h("dt", {}, "This device"), h("dd", {}, `${match.address}, ${match.device}`),
          h("dt", {}, "Why"), h("dd", {}, match.why),
          advisory.vector ? [h("dt", {}, `CVSS ${advisory.cvss ?? ""}`.trim()), h("dd", { class: "mono" }, advisory.vector)] : null,
          h("dt", {}, "Published"), h("dd", {}, advisory.published.slice(0, 10)),
          h("dt", {}, "Last changed"), h("dd", {}, advisory.modified.slice(0, 10)),
          advisory.products.length
            ? [h("dt", {}, "Names"), h("dd", {}, advisory.products.slice(0, 12).map((p) => h("div", {}, `${p.vendor} ${p.product}: ${p.versions}`)),
              advisory.products.length > 12 ? h("div", { class: "hint" }, `and ${count(advisory.products.length - 12)} more`) : null)]
            : null),
        links.length ? [h("h4", {}, "References"), h("ul", { class: "links" }, links)] : null,
        h("div", { class: "row" },
          h("button", { type: "button", "data-needs": "configure", onclick: (event) => createTask("vulnerability", `${match.cve}@${match.address}`, navigate, event.currentTarget) }, "Create task"),
          h("button", { type: "button", class: "quiet", onclick: () => navigate("inventory", { address: match.address }) }, "Open the device in the inventory"))));
    }

    function drawDetailPrompt() {
      if (view.selected) return;
      replace(detail, h("section", { class: "plate" }, empty("Choose a match", "What the advisory says, why it names this device, and what CISA asks for when it is exploited.")));
    }

    // -- loading ------------------------------------------------------------------------
    async function load() {
      try {
        const site = (await picker.refresh())?.name;
        [view.found, view.status] = await Promise.all([get(`/vulnerabilities${query({ site })}`), get("/advisories")]);
      } catch (error) {
        problem(error);
        return;
      }
      drawFigures();
      drawList();
      drawDevices();
      drawFeeds();
      drawDetailPrompt();
    }

    let pending = null;
    const later = () => {
      if (pending) return;
      pending = setTimeout(() => {
        pending = null;
        load();
      }, 600);
    };

    importButton.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files?.[0];
      fileInput.value = "";
      if (!file) return;
      if (file.size > MAX_UPLOAD) {
        toast(`${file.name} is ${bytes(file.size)}; a page may send up to ${bytes(MAX_UPLOAD)}. Import it with pyscan cve import on the console's machine.`, "problem");
        return;
      }
      importButton.disabled = true;
      importButton.textContent = `Importing ${bytes(file.size)}`;
      try {
        const done = await request("PUT", `/advisories/import${query({ name: file.name })}`, file);
        toast(done.kind === "kev"
          ? `Imported CISA's catalog: ${plural(done.items, "entry", "entries")}.`
          : `Imported ${plural(done.items, "advisory", "advisories")}: ${count(done.added)} new, ${count(done.updated)} updated.`);
      } catch (error) {
        problem(error);
      } finally {
        importButton.disabled = false;
        importButton.textContent = "Import a feed";
      }
    });
    find.addEventListener("input", drawList);
    offs.push(on("advisories", load), on("assets", later), on("resync", load));
    load();
    return () => {
      offs.forEach((off) => off());
      clearTimeout(pending);
    };
  },
};

// The lab's practice feed, imported from the Lab display.
export async function importPractice() {
  const done = await post("/lab/advisories");
  toast(`Imported the practice feed: ${plural(done.items, "made-up advisory", "made-up advisories")}.`);
  return done;
}
