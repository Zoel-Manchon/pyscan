// The inventory: every device on the OT network, merged per address from what
// the traffic says about it (passive: nothing was sent to learn it) and what a
// scan or sweep found (active), with each fact marked by where it came from.
// A vendor, a product or a firmware string is the device's own word, so it
// goes in as text and nothing else.

import { download } from "../download.js";
import { get, on, query } from "../api.js";
import { clock, count, dateTime, empty, h, plural, problem, replace, segmented, table } from "../dom.js";
import { eventSite, sitePicker } from "../sites.js";
import { exploitedTag, scoreText } from "./vulns.js";

const ROLES = [["", "Every role"], ["PLC", "PLCs"], ["HMI", "HMIs"], ["Engineering workstation", "Engineering"], ["Unknown", "Unknown"]];
const CHANGE_WORD = {
  "new asset": "New asset",
  "identity changed": "Identity changed",
  "firmware changed": "Firmware changed",
  "new protocol": "New protocol",
};
const SEEN_BY = { monitor: "Traffic", scan: "Scan", sweep: "Sweep" };
const SOURCE = {
  passive: ["Passive", "Seen in traffic: nothing was sent to learn it."],
  active: ["Active", "From a scan or sweep this console sent."],
};

// Where one fact came from: the wire, a scan, or both.
export function sourceTag(kinds) {
  if (!kinds?.length) return null;
  const words = kinds.map((k) => SOURCE[k]?.[0] ?? k);
  const hint = kinds.map((k) => SOURCE[k]?.[1] ?? k).join(" ");
  return h("span", { class: `tag ${kinds.includes("active") ? "active" : ""}`, title: hint }, words.join(" and "));
}

function device(asset) {
  const identity = asset.identity ?? {};
  const name = [identity.vendor, identity.product].filter(Boolean).join(" ");
  return name || asset.vendor || "";
}

function changeDetail(change) {
  const moved = change.old_value && change.new_value && change.kind !== "new protocol"
    ? h("span", { class: "muted" }, ` (${change.old_value} to ${change.new_value})`)
    : null;
  return [change.summary, moved];
}

export default {
  id: "inventory",
  title: "Inventory",
  mount(root, { params, navigate }) {
    const view = { assets: [], changes: [], vulns: [], role: "", selected: params.get("address") ?? null };
    const offs = [];
    // Each site has its own inventory: another site's devices are another plant's.
    const picker = sitePicker(() => {
      view.selected = null;
      load();
    });

    const figures = h("div", { class: "figures" });
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("div", { class: "title-row" }, h("h1", {}, "Inventory"), picker.node),
        h("p", {}, "Every device on the OT network: what its own traffic says about it, and what a scan found. Each fact says where it came from."),
        h("div", { class: "row" },
          h("button", { type: "button", class: "small quiet", title: "For a CMDB: the documented pyscan-inventory format, version 1", onclick: () => exportAs("json") }, "Export JSON"),
          h("button", { type: "button", class: "small quiet", title: "For a spreadsheet: every cell made safe to open", onclick: () => exportAs("csv") }, "Export CSV"))),
      figures));
    function exportAs(format) {
      const site = picker.current && !picker.current.local ? picker.current.name : "";
      const day = new Date().toISOString().slice(0, 10).replaceAll("-", "");
      download(`/assets/export${query({ format, site })}`, `pyscan-inventory-${day}.${format}`);
    }

    const find = h("input", { type: "search", placeholder: "Address, vendor, product, protocol, port", "aria-label": "Find an asset", autocomplete: "off" });
    const shown = h("span", { class: "muted" });
    const assets = h("div");
    const roles = segmented(ROLES, "", (key) => {
      view.role = key;
      drawAssets();
    }, "Role");
    const plate = h("div", { class: "stack" });
    const changes = h("div");

    root.append(h("div", { class: "grid-main-side" },
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "inventory-assets" },
          h("div", { class: "plate-head" }, h("h3", { id: "inventory-assets" }, "Assets"), shown),
          h("div", { class: "list-tools" }, roles, h("div", { class: "spacer" }, find)),
          assets),
        h("section", { class: "plate", "aria-labelledby": "inventory-changes" },
          h("div", { class: "plate-head" }, h("h3", { id: "inventory-changes" }, "Changes"),
            h("span", { class: "muted" }, "New devices, new protocols, a different identity or firmware")),
          changes)),
      plate));

    // -- the asset list ---------------------------------------------------------
    function matches(asset) {
      if (view.role && (asset.role ?? "Unknown") !== view.role) return false;
      const needle = find.value.trim().toLowerCase();
      if (!needle) return true;
      return [asset.address, asset.mac, device(asset), asset.identity?.firmware, asset.protocols.join(" "), asset.role,
        asset.open_ports.join(" "), Object.values(asset.services ?? {}).join(" ")]
        .filter(Boolean).join(" ").toLowerCase().includes(needle);
    }

    function drawFigures() {
      const by = (role) => view.assets.filter((a) => a.role === role).length;
      replace(figures,
        h("div", {}, h("span", { class: "figure" }, count(view.assets.length)), h("span", { class: "label" }, "Assets")),
        h("div", {}, h("span", { class: "figure" }, count(by("PLC"))), h("span", { class: "label" }, "PLCs and RTUs")),
        h("div", {}, h("span", { class: "figure" }, count(by("HMI") + by("Engineering workstation"))), h("span", { class: "label" }, "Stations")),
        h("div", {}, h("span", { class: "figure" }, count(view.changes.length)), h("span", { class: "label" }, "Changes")));
    }

    function drawAssets() {
      const rows = view.assets.filter(matches);
      shown.textContent = rows.length === view.assets.length
        ? plural(view.assets.length, "asset")
        : `${count(rows.length)} of ${plural(view.assets.length, "asset")}`;
      if (!view.assets.length) {
        replace(assets, picker.current && !picker.current.local
          ? empty(`Nothing reported from site ${picker.current.name} yet`,
            "Its sensors list every device that sends OT traffic on the wire they watch.")
          : empty("Nothing in the inventory yet",
            "Replay a capture, watch an interface or learn a baseline: every device that sends OT traffic is listed. A sweep adds what it finds."));
        return;
      }
      if (!rows.length) {
        replace(assets, empty("Nothing matches", "Try another role, or part of an address, a vendor or a protocol."));
        return;
      }
      replace(assets, table(
        [
          { label: "Address", cell: (a) => h("span", { class: "alarm-route" }, a.address) },
          { label: "Role", cell: (a) => a.role ?? h("span", { class: "muted" }, "Not seen in traffic") },
          { label: "Device", cell: (a) => device(a) || "-" },
          { label: "Firmware", cell: (a) => a.identity?.firmware ?? "-" },
          { label: "OT protocols", cell: (a) => (a.protocols.length ? h("span", { class: "proto-ot" }, a.protocols.join(", ")) : "-") },
          { label: "Peers", cell: (a) => count(a.peers.length), num: true },
          { label: "Seen by", cell: (a) => a.seen_by.map((s) => SEEN_BY[s] ?? s).join(", ") },
          { label: "Last seen (UTC)", cell: (a) => dateTime(a.last_seen), class: "nowrap" },
        ],
        rows,
        {
          caption: "Assets",
          selected: (a) => a.address === view.selected,
          onSelect: (a) => {
            view.selected = a.address;
            drawAssets();
            drawPlate();
          },
        },
      ));
      assets.querySelector(".table-wrap")?.classList.add("scroll-tall");
    }

    // -- one asset's faceplate --------------------------------------------------
    function fact(label, value, kinds) {
      if (value === null || value === undefined || value === "" || (Array.isArray(value) && !value.length)) return null;
      return [h("dt", {}, label), h("dd", {}, value, sourceTag(kinds))];
    }

    function drawPlate() {
      const asset = view.assets.find((a) => a.address === view.selected);
      if (!asset) {
        replace(plate, h("section", { class: "plate" }, empty("Choose an asset", "Its role and the evidence for it, what it said about itself, and whom it talks to.")));
        return;
      }
      const sources = asset.sources ?? {};
      const identity = asset.identity ?? {};
      const known = new Set(view.assets.map((a) => a.address));
      const peers = asset.peers.map((peer) => (known.has(peer)
        ? h("button", { type: "button", class: "quiet", onclick: () => {
          view.selected = peer;
          drawAssets();
          drawPlate();
        } }, peer)
        : h("span", {}, peer)));
      const services = Object.entries(asset.services ?? {});
      const mine = view.changes.filter((c) => c.address === asset.address);
      replace(plate,
        h("section", { class: "plate", "aria-labelledby": "inventory-asset" },
          h("div", { class: "plate-head" }, h("h3", { id: "inventory-asset" }, asset.address),
            h("span", { class: "muted" }, asset.role ?? "Role unknown")),
          // A scan transmits: it opens in Scan, which shows its plan and asks first. It would
          // leave from this console, so it is offered only for this console's own site:
          // a sensor never sends, and another site's network is not this one.
          picker.current?.local === false
            ? h("p", { class: "hint" }, `Seen by a sensor at site ${picker.current.name}. Sensors only listen, and a scan from here would not reach that network.`)
            : h("div", { class: "row" },
              h("button", { type: "button", class: "quiet", "data-needs": "transmit", onclick: () => navigate("scan", { target: asset.address }) }, "Scan this address")),
          h("dl", { class: "facts" },
            fact("Role", asset.role ? [asset.role, h("div", { class: "hint" }, asset.role_evidence)] : null, sources.role),
            fact("Device", [identity.vendor, identity.product].filter(Boolean).join(" "), sources.identity),
            fact("Firmware", identity.firmware, sources.identity),
            fact("Serial", identity.serial, sources.identity),
            fact("Said in", identity.source, sources.identity),
            fact("Advisories", advisoriesFact(asset)),
            fact("Vendor", asset.vendor ? `${asset.vendor}, from its network card` : null, sources.vendor),
            fact("MAC", asset.mac ? h("span", { class: "mono" }, asset.mac) : null, sources.mac),
            fact("OT protocols", asset.protocols.join(", "), sources.protocols),
            fact("Talks to", peers.length ? h("div", { class: "peer-list" }, peers) : null, sources.peers),
            fact("Open ports", asset.open_ports.join(", "), sources.open_ports),
            fact("Services", services.length ? services.map(([port, text]) => h("div", {}, `${port}: ${text}`)) : null, sources.services),
            fact("First seen", `${dateTime(asset.first_seen)} UTC`),
            fact("Last seen", `${dateTime(asset.last_seen)} UTC`))),
        h("section", { class: "plate", "aria-labelledby": "inventory-asset-changes" },
          h("div", { class: "plate-head" }, h("h3", { id: "inventory-asset-changes" }, "Its changes")),
          mine.length
            ? h("ol", { class: "timeline" }, mine.map((c) => h("li", {},
              h("span", { class: "when" }, clock(c.ts)), h("span", { class: "kind" }, CHANGE_WORD[c.kind] ?? c.kind),
              h("span", { class: "detail" }, changeDetail(c)))))
            : h("p", { class: "muted" }, "None recorded.")));
    }

    // The advisories on file that name this device: the worst one, and the way to the rest.
    function advisoriesFact(asset) {
      const mine = view.vulns.filter((m) => m.address === asset.address);
      if (!mine.length) return null;
      const worst = mine[0]; // the engine sorts the most urgent first
      const exploited = mine.filter((m) => m.exploited).length;
      return [
        h("div", {}, `${plural(mine.length, "advisory", "advisories")} ${mine.length === 1 ? "names" : "name"} it`, exploited ? exploitedTag() : null),
        h("div", {}, h("span", { class: "mono" }, worst.cve), " ", scoreText(worst.score, worst.severity)),
        h("button", { type: "button", class: "quiet", onclick: () => navigate("vulns", { address: asset.address }) }, "Open in vulnerabilities"),
      ];
    }

    // -- the change log -----------------------------------------------------------
    function drawChanges() {
      if (!view.changes.length) {
        replace(changes, h("p", { class: "muted" }, "None yet. Once a baseline is learned, a device that appears or changes raises an alarm too."));
        return;
      }
      replace(changes, table(
        [
          { label: "When (UTC)", cell: (c) => dateTime(c.ts), class: "nowrap" },
          { label: "Address", cell: (c) => h("span", { class: "alarm-route" }, c.address) },
          { label: "Change", cell: (c) => CHANGE_WORD[c.kind] ?? c.kind, class: "nowrap" },
          { label: "Detail", cell: changeDetail },
          { label: "Protocol", cell: (c) => (c.protocol ? h("span", { class: "proto-ot" }, c.protocol) : "-") },
        ],
        view.changes,
        {
          caption: "Changes",
          onSelect: (c) => {
            view.selected = c.address;
            drawAssets();
            drawPlate();
          },
        },
      ));
      changes.querySelector(".table-wrap")?.classList.add("scroll-tall");
    }

    async function load() {
      try {
        const site = (await picker.refresh())?.name;
        const [rows, log, vulns] = await Promise.all([get(`/assets${query({ site })}`), get(`/assets/changes${query({ site, limit: 500 })}`),
          get(`/vulnerabilities${query({ site })}`).catch(() => null)]);
        view.assets = rows;
        view.changes = log;
        view.vulns = vulns?.matches ?? [];
      } catch (error) {
        problem(error);
      }
      if (!view.selected && view.assets.length) view.selected = (view.assets.find((a) => a.role === "PLC") ?? view.assets[0]).address;
      drawFigures();
      drawAssets();
      drawPlate();
      drawChanges();
    }

    // A run saves its inventory every few seconds: one reload per burst of events.
    let pending = null;
    const later = () => {
      if (pending) return;
      pending = setTimeout(() => {
        pending = null;
        load();
      }, 400);
    };

    find.addEventListener("input", drawAssets);
    offs.push(
      on("assets", (event) => {
        if (eventSite(event, picker.sites) === picker.current?.name) later();
      }),
      on("sensors", () => picker.refresh().catch(() => {})), // a first sensor brings a new site
      on("resync", later),
      () => clearTimeout(pending),
    );
    load();
    return () => offs.forEach((off) => off());
  },
};
