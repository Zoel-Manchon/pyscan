// Captures: the files on hand, one of them read a page at a time, and
// recording new ones from an interface. A capture can be gigabytes: the
// engine streams it, and this display only ever holds one page.

import { del, get, on, post, query, request, whenBridge } from "../api.js";
import {
  bytes, clock, confirm, count, dateTime, empty, endpoint, field, h, plural, problem, replace, select, table, toast,
} from "../dom.js";

const PAGE = 100;
const LIVE_LINES = 12;
const ORIGIN = { lab: "Lab", upload: "Uploaded", file: "Opened from disk", live: "Recorded here" };

function stamp(ts) {
  if (!ts) return "-";
  return `${clock(ts)}.${String(Math.floor((ts % 1) * 1000)).padStart(3, "0")}`;
}

function packetsOf(capture) {
  return capture.packets === null || capture.packets === undefined ? "Counting" : count(capture.packets);
}

export default {
  id: "captures",
  title: "Captures",
  mount(root, { params, navigate }) {
    const view = {
      captures: [],
      selected: params.get("capture") ? Number(params.get("capture")) : null,
      filter: { protocol: "", host: "", port: "" },
      offset: 0,
      packet: null,
      recording: null,
      status: null,
      native: null,
    };
    const offs = [];
    let pageRequest = null;

    // -- head -------------------------------------------------------------------
    const fileInput = h("input", { type: "file", accept: ".pcap,.pcapng,.cap", hidden: true });
    const openButton = h("button", { type: "button", class: "primary", "data-needs": "configure" }, "Open a capture file");
    root.append(h("div", { class: "display-head" },
      h("div", {},
        h("h1", {}, "Captures"),
        h("p", {}, "Open a pcap or pcapng file and page through its packets, or record traffic from an interface.")),
      h("div", { class: "display-actions" }, openButton, fileInput)));

    // -- the viewer in the main column; the library and the recorder beside it ----
    const viewer = h("section", { class: "plate", "aria-labelledby": "captures-viewer" });
    const library = h("div");
    const recorder = h("div");
    root.append(h("div", { class: "grid-main-side" },
      viewer,
      h("div", { class: "stack" },
        h("section", { class: "plate", "aria-labelledby": "captures-library" },
          h("div", { class: "plate-head" }, h("h3", { id: "captures-library" }, "On file")), library),
        h("section", { class: "plate", "aria-labelledby": "captures-record", "data-needs": "operate" },
          h("div", { class: "plate-head" }, h("h3", { id: "captures-record" }, "Record live traffic")), recorder))));

    // -- opening a file -----------------------------------------------------------
    async function openFile() {
      const native = view.native;
      if (native && view.status?.captures.local_files) {
        let path;
        try {
          path = await native.pick_capture();
        } catch (error) {
          problem(error);
          return;
        }
        if (!path) return;
        openButton.disabled = true;
        try {
          const row = await post("/captures/open", { path });
          toast(`Opened ${row.name}.`);
          await loadLibrary(row.id);
        } catch (error) {
          problem(error);
        } finally {
          openButton.disabled = false;
        }
        return;
      }
      fileInput.click();
    }

    openButton.addEventListener("click", openFile);
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files?.[0];
      fileInput.value = "";
      if (!file) return;
      const limit = view.status?.captures.max_upload ?? Infinity;
      if (file.size > limit) {
        toast(`${file.name} is ${bytes(file.size)}; this console takes files up to ${bytes(limit)}.`, "problem");
        return;
      }
      openButton.disabled = true;
      openButton.textContent = `Uploading ${bytes(file.size)}`;
      try {
        const row = await request("PUT", `/captures/upload${query({ name: file.name })}`, file);
        toast(`Added ${row.name}.`);
        await loadLibrary(row.id);
      } catch (error) {
        problem(error);
      } finally {
        openButton.disabled = false;
        openButton.textContent = "Open a capture file";
      }
    });

    // -- the library ------------------------------------------------------------
    async function loadLibrary(chosen) {
      try {
        view.captures = await get("/captures");
      } catch (error) {
        replace(library, h("p", { class: "error-text" }, error.message));
        return;
      }
      if (chosen !== undefined) view.selected = chosen;
      if (view.selected && !view.captures.some((c) => c.id === view.selected)) view.selected = null;
      drawLibrary();
      if (chosen !== undefined || !view.selected) openViewer();
    }

    function drawLibrary() {
      if (!view.captures.length) {
        replace(library, h("p", { class: "muted" }, "None yet."));
        return;
      }
      replace(library, h("ul", { class: "pick-list", "aria-label": "Captures on file" },
        view.captures.map((c) => h("li", {},
          h("button", {
            type: "button",
            "aria-current": c.id === view.selected ? "true" : undefined,
            onclick: () => {
              view.selected = c.id;
              view.offset = 0;
              view.packet = null;
              drawLibrary();
              openViewer();
            },
          },
          h("span", { class: "pick-name" }, c.name),
          h("span", { class: c.available ? "pick-meta" : "pick-meta error-text" }, c.available
            ? `${packetsOf(c)} packets, ${bytes(c.size)}, ${ORIGIN[c.origin] ?? c.origin}, ${dateTime(c.created_at)}`
            : "The file is no longer there"))))));
    }

    // -- the viewer ---------------------------------------------------------------
    const protocol = h("select");
    const host = h("input", { placeholder: "any address", autocomplete: "off", spellcheck: "false" });
    const port = h("input", { type: "number", min: "0", max: "65535", placeholder: "any", class: "port" });
    const listBox = h("div");
    const pager = h("div", { class: "pager" });
    const detail = h("div", { class: "packet-detail" });

    function filterParams() {
      const f = view.filter;
      return { protocol: f.protocol || undefined, host: f.host || undefined, port: f.port === "" ? undefined : f.port };
    }

    function applyFilter() {
      view.filter = { protocol: protocol.value, host: host.value.trim(), port: port.value.trim() };
      view.offset = 0;
      view.packet = null;
      loadPage();
    }
    for (const input of [host, port]) {
      input.addEventListener("keydown", (event) => {
        if (event.key === "Enter") applyFilter();
      });
    }
    protocol.addEventListener("change", applyFilter);

    function openViewer() {
      const capture = view.captures.find((c) => c.id === view.selected);
      if (!capture) {
        replace(viewer, h("h3", { id: "captures-viewer", class: "visually-hidden" }, "Packets"),
          empty(view.captures.length ? "Choose a capture" : "No captures yet",
            view.captures.length
              ? "Pick one from the list beside this, or open a pcap or pcapng file."
              : "Open a pcap or pcapng file, record from an interface, or generate the lab capture.",
            view.captures.length ? null : h("button", { type: "button", onclick: () => navigate("lab") }, "Open the lab")));
        return;
      }
      const facts = [plural(capture.packets ?? 0, "packet"), bytes(capture.size), ORIGIN[capture.origin] ?? capture.origin];
      if (capture.packets === null) facts[0] = "Counting packets";
      replace(viewer,
        h("div", { class: "plate-head" },
          h("div", {}, h("h3", { id: "captures-viewer" }, capture.name), h("span", { class: "muted" }, facts.join(", "))),
          h("div", { class: "display-actions" },
            h("button", { type: "button", "data-needs": "operate", onclick: () => navigate("monitor", { capture: capture.id }) }, "Replay in the monitor"),
            h("button", { type: "button", class: "quiet", "data-needs": "configure", onclick: () => remove(capture) }, "Remove"))),
        capture.available
          ? [
            h("div", { class: "list-tools" },
              field("Protocol", protocol), field("Host", host), field("Port", port),
              h("button", { type: "button", onclick: applyFilter }, "Apply filter"),
              h("button", { type: "button", class: "quiet", onclick: () => {
                protocol.value = "";
                host.value = "";
                port.value = "";
                applyFilter();
              } }, "Clear")),
            listBox, pager, detail,
          ]
          : h("p", { class: "error-text" }, "The file is no longer where it was. Remove it from the list, or put it back and open it again."));
      if (capture.available) loadPage();
    }

    async function loadPage() {
      const id = view.selected;
      pageRequest?.abort();
      pageRequest = new AbortController();
      replace(detail);
      replace(listBox, h("p", { class: "muted" }, "Reading"));
      let page;
      try {
        page = await get(`/captures/${id}/packets${query({ offset: view.offset, limit: PAGE, ...filterParams() })}`, { signal: pageRequest.signal });
      } catch (error) {
        if (error.name === "AbortError") return;
        replace(listBox, h("p", { class: "error-text" }, error.message));
        replace(pager);
        return;
      }
      if (id !== view.selected) return;
      drawPage(page);
    }

    function drawPage(page) {
      const filtered = Boolean(view.filter.protocol || view.filter.host || view.filter.port !== "");
      if (!page.items.length) {
        replace(listBox, empty(filtered ? "No packet matches that filter" : "This capture holds no packets",
          filtered ? "Loosen the filter, or clear it." : null));
        replace(pager);
        return;
      }
      let selectedRow = null;
      const wrap = table(
        [
          { label: "No.", cell: (p) => String(p.number), num: true },
          { label: "Time (UTC)", cell: (p) => stamp(p.ts), class: "nowrap" },
          { label: "Source", cell: (p) => endpoint(p.src, p.sport) },
          { label: "Destination", cell: (p) => endpoint(p.dst, p.dport) },
          { label: "Protocol", cell: (p) => (p.protocol === p.transport ? p.protocol : h("span", { class: "proto-ot" }, p.protocol)) },
          { label: "Length", cell: (p) => count(p.length), num: true },
          { label: "Info", cell: (p) => p.info || p.flags || "", class: "info" },
        ],
        page.items,
        {
          caption: "Packets",
          selected: (p) => p.number === view.packet,
          onSelect: (p, tr) => {
            selectedRow?.removeAttribute("aria-selected");
            wrap.querySelector('tr[aria-selected="true"]')?.removeAttribute("aria-selected");
            tr.setAttribute("aria-selected", "true");
            selectedRow = tr;
            showPacket(p.number);
          },
        },
      );
      wrap.classList.add("scroll-tall");
      // Up and Down walk the list, as in any packet viewer.
      wrap.addEventListener("keydown", (event) => {
        if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
        const row = event.target.closest("tr");
        const next = event.key === "ArrowDown" ? row?.nextElementSibling : row?.previousElementSibling;
        if (!next) return;
        event.preventDefault();
        next.focus();
        next.click();
      });
      replace(listBox, wrap);

      const first = view.offset + 1;
      const last = view.offset + page.items.length;
      const capture = view.captures.find((c) => c.id === view.selected);
      const total = !filtered && capture?.packets !== null && capture?.packets !== undefined ? ` of ${count(capture.packets)}` : "";
      replace(pager,
        h("button", { type: "button", disabled: view.offset === 0, onclick: () => {
          view.offset = Math.max(0, view.offset - PAGE);
          loadPage();
        } }, "Previous"),
        h("span", { class: "muted", "aria-live": "polite" }, `${filtered ? "Matches" : "Packets"} ${count(first)} to ${count(last)}${total}`),
        h("button", { type: "button", disabled: !page.more, onclick: () => {
          view.offset += PAGE;
          loadPage();
        } }, "Next"));
      if (view.packet) showPacket(view.packet);
      else replace(detail, h("p", { class: "muted" }, "Choose a packet to see its fields and bytes. Up and Down move through the list."));
    }

    async function showPacket(number) {
      view.packet = number;
      let p;
      try {
        p = await get(`/captures/${view.selected}/packets/${number}`);
      } catch (error) {
        replace(detail, h("p", { class: "error-text" }, error.message));
        return;
      }
      if (view.packet !== number) return;
      replace(detail,
        h("div", {},
          h("h4", {}, `Packet ${count(p.number)}`),
          h("dl", { class: "facts" },
            h("dt", {}, "Time"), h("dd", {}, `${dateTime(p.ts)}.${String(Math.floor((p.ts % 1) * 1000)).padStart(3, "0")} UTC`),
            h("dt", {}, "Protocol"), h("dd", {}, p.protocol === p.transport ? p.protocol : `${p.protocol} over ${p.transport}`),
            h("dt", {}, "Source"), h("dd", {}, endpoint(p.src, p.sport)),
            h("dt", {}, "Destination"), h("dd", {}, endpoint(p.dst, p.dport)),
            p.flags ? [h("dt", {}, "Flags"), h("dd", {}, p.flags)] : null,
            h("dt", {}, "Length"), h("dd", {}, `${plural(p.bytes, "byte")} captured, ${plural(p.payload_length, "byte")} of payload`),
            p.ip_version ? [h("dt", {}, "IP version"), h("dd", {}, String(p.ip_version))] : null,
            h("dt", {}, "Link type"), h("dd", {}, String(p.linktype)),
            p.info ? [h("dt", {}, "Info"), h("dd", {}, p.info)] : null)),
        h("div", { class: "hex", role: "region", "aria-label": `Bytes of packet ${p.number}`, tabindex: "0" },
          p.hex.map((line) => h("div", { class: "hex-line" },
            h("span", { class: "off" }, line.offset), h("span", {}, line.hex), h("span", {}, line.text))),
          p.truncated ? h("div", { class: "muted" }, `Only the first ${count(p.hex.length * 16)} bytes are shown.`) : null));
    }

    async function remove(capture) {
      const inside = capture.origin !== "file";
      const yes = await confirm({
        title: `Remove ${capture.name}?`,
        body: h("p", {}, inside
          ? "The file is deleted from pyscan's data folder. Reports already written from it stay."
          : "It leaves this list. The file itself stays where it is on disk."),
        confirmLabel: inside ? "Delete the capture" : "Remove from the list",
      });
      if (!yes) return;
      try {
        await del(`/captures/${capture.id}`);
        toast(inside ? `Deleted ${capture.name}.` : `Removed ${capture.name} from the list.`);
        view.selected = null;
        await loadLibrary();
        openViewer();
      } catch (error) {
        problem(error);
      }
    }

    // -- the recorder ------------------------------------------------------------
    const iface = h("select", { id: "rec-iface" });
    const bpf = h("input", { id: "rec-bpf", class: "mono", placeholder: "blank: everything", autocomplete: "off", spellcheck: "false" });
    const backend = select([["auto", "Automatic"], ["rust", "rust"], ["scapy", "scapy"], ["af_packet", "af_packet"]], "auto", { id: "rec-backend" });
    const limit = h("input", { id: "rec-limit", type: "number", min: "1", value: "100000", class: "count-input" });
    const record = h("button", { type: "button", class: "primary" }, "Start recording");
    const recordState = h("div", { "aria-live": "polite" });
    const liveLines = h("div", { class: "live-lines", "aria-label": "Packets as they arrive" });

    function drawRecorder() {
      const capture = view.status?.capture;
      if (capture && !capture.backend) {
        replace(recorder,
          h("p", { class: "error-text" }, capture.problem ?? "No live-capture back end is available on this computer."),
          h("p", {}, h("button", { type: "button", class: "quiet", onclick: () => navigate("overview") }, "See what is missing")));
        return;
      }
      replace(recorder,
        h("div", { class: "stack" },
          field("Interface", iface),
          field("Kernel filter (BPF)", bpf, "Written as for tcpdump, e.g. tcp port 502"),
          h("div", { class: "row" }, field("Back end", backend), field("Stop after (packets)", limit)),
          h("div", { class: "row" }, record),
          recordState, liveLines));
      drawRecording();
    }

    // Built once: progress arrives twice a second, and a button rebuilt that often loses clicks.
    const recFigures = h("div", { class: "figures" });
    const recProtocols = h("p", { class: "muted" });
    const recStop = h("button", { type: "button" }, "Stop");
    const recRunning = h("div", { class: "stack" }, recFigures, recProtocols, h("div", { class: "row" }, recStop));
    const recIdle = h("p", { class: "hint" }, "The recording is saved as a pcap in pyscan's data folder and appears under On file.");
    recStop.addEventListener("click", async () => {
      if (!view.recording) return;
      recStop.disabled = true;
      try {
        await post(`/runs/${view.recording.id}/stop`);
      } catch (error) {
        problem(error);
        recStop.disabled = false;
      }
    });

    function drawRecording(progress) {
      const run = view.recording;
      record.disabled = Boolean(run);
      if (!run) {
        replace(recordState, recIdle);
        return;
      }
      const s = { ...(run.summary ?? {}), ...(progress ?? {}) };
      replace(recFigures,
        h("div", {}, h("span", { class: "figure" }, count(s.packets ?? 0)), h("span", { class: "label" }, "Packets")),
        h("div", {}, h("span", { class: "figure" }, bytes(s.bytes ?? 0)), h("span", { class: "label" }, "Written")));
      recProtocols.textContent = Object.entries(s.protocols ?? {}).map(([name, n]) => `${name} ${count(n)}`).join(", ");
      if (recordState.firstChild !== recRunning) {
        recStop.disabled = false;
        replace(recordState, recRunning);
      }
    }

    function addLiveLines(rows) {
      for (const row of rows) {
        liveLines.prepend(h("div", {},
          h("span", { class: "muted" }, stamp(row.ts)), " ", endpoint(row.src, row.sport), " to ", endpoint(row.dst, row.dport), " ",
          row.protocol === row.transport ? row.protocol : h("span", { class: "proto-ot" }, row.protocol)));
      }
      while (liveLines.childElementCount > LIVE_LINES) liveLines.lastElementChild.remove();
    }

    record.addEventListener("click", async () => {
      const max = Number(limit.value);
      if (!Number.isInteger(max) || max < 1) {
        limit.setAttribute("aria-invalid", "true");
        limit.focus();
        return;
      }
      limit.removeAttribute("aria-invalid");
      record.disabled = true;
      try {
        view.recording = await post("/captures/record", {
          iface: iface.value || null, bpf: bpf.value.trim() || null, backend: backend.value, max_packets: max,
        });
        replace(liveLines);
        drawRecording();
      } catch (error) {
        problem(error);
        record.disabled = false;
      }
    });

    // -- loading ------------------------------------------------------------------
    async function loadStatus() {
      try {
        const [status, interfaces] = await Promise.all([get("/status"), get("/interfaces")]);
        view.status = status;
        // Only the desktop window has native dialogs; a browser never waits for them.
        if (status.mode === "desktop") whenBridge().then((native) => { view.native = native; });
        replace(protocol, h("option", { value: "" }, "Any protocol"),
          status.captures.protocols.map((name) => h("option", { value: name }, name === "OT" ? "Any OT protocol" : name)));
        protocol.value = view.filter.protocol;
        limit.max = String(status.captures.record_limit);
        replace(iface, h("option", { value: "" }, "Default interface"),
          interfaces.map((i) => h("option", { value: i.name },
            `${i.label}${i.addresses.length ? ` (${i.addresses.join(", ")})` : ""}${i.loopback ? ", loopback" : ""}`)));
        const job = status.jobs.find((j) => j.kind === "record");
        view.recording = job ? await get(`/runs/${job.id}`) : null;
        drawRecorder();
      } catch (error) {
        problem(error);
      }
    }

    offs.push(
      on("capture", (event) => {
        if (event.event === "counted") {
          const capture = view.captures.find((c) => c.id === event.id);
          if (capture) capture.packets = event.packets;
          drawLibrary();
          return;
        }
        loadLibrary();
      }),
      on("record.progress", (progress) => {
        if (!view.recording || progress.id !== view.recording.id) return;
        drawRecording(progress);
        addLiveLines(progress.recent ?? []);
      }),
      on("run", async (event) => {
        if (event.kind !== "record") return;
        if (event.status === "running") {
          if (!view.recording) view.recording = await get(`/runs/${event.id}`).catch(() => null);
          drawRecording();
          return;
        }
        if (!view.recording || view.recording.id !== event.id) return;
        view.recording = null;
        drawRecording();
        const run = await get(`/runs/${event.id}`).catch(() => null);
        if (event.status === "failed") toast(`The recording failed: ${event.error}`, "problem");
        else if (run?.summary?.capture_id) {
          toast(`Recorded ${plural(run.summary.packets, "packet")} to ${run.summary.file}.`);
          await loadLibrary(run.summary.capture_id);
        } else toast("The recording stopped before any packet arrived, so nothing was saved.");
      }),
      on("resync", () => {
        loadLibrary();
        loadStatus();
      }),
    );

    drawRecorder();
    loadStatus();
    loadLibrary(view.selected ?? undefined);
    return () => {
      pageRequest?.abort();
      offs.forEach((off) => off());
    };
  },
};
