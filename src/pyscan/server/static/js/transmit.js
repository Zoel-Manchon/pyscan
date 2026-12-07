// Scans and sweeps put packets on someone's network. Nothing starts until the
// operator has read what the engine says it would send, in the engine's own
// figures, and pressed a button that names the target. The engine writes
// what, when and which targets to the audit log.

import { post } from "./api.js";
import { confirm, count, dateTime, h, plural, table, toast } from "./dom.js";

const OT_NAMES = { 502: "Modbus (502)", 2404: "IEC-104 (2404)", 102: "S7comm (102)" };

function planBody(plan) {
  const many = plan.addresses > 1;
  const facts = h("dl", { class: "facts" },
    h("dt", {}, many ? "Addresses" : "Target"),
    h("dd", {}, many ? `${plan.targets}, ${plural(plan.addresses, "address", "addresses")}` : plan.targets),
    h("dt", {}, "Ports"), h("dd", {}, plural(plan.ports, "port")),
    h("dt", {}, "Technique"), h("dd", {}, plan.technique),
    plan.discovery !== undefined
      ? [h("dt", {}, "Discovery"), h("dd", {}, plan.discovery ? "TCP ping first; only hosts that answer are probed" : "Every address is probed")]
      : null,
    h("dt", {}, "Rate"), h("dd", {}, plan.max_rate ? `At most ${count(plan.max_rate)} probes a second` : "No limit"),
    h("dt", {}, "Probes"), h("dd", {}, `Up to ${count(plan.most_probes)}, counting retries`));
  const caution = plan.ot
    ? h("div", { class: "caution", role: "note" },
      h("strong", {}, "OT devices may be on the receiving end. "),
      plan.ot_ports.length
        ? `The ports include ${plan.ot_ports.map((p) => OT_NAMES[p] ?? p).join(", ")}. `
        : `${plan.technique} talks the device's own protocol. `,
      "Some PLCs and RTUs fault, restart or drop their HMI sessions when probed. Go ahead only with the asset owner's agreement, outside production hours, at a low rate.")
    : null;
  return [
    h("p", {}, `pyscan will send packets from this computer to ${plan.targets}.`),
    facts,
    caution,
    h("p", { class: "hint" }, "The audit log records this with its targets and the time."),
  ];
}

// Ask the engine first; it answers 428 with the plan. Resolves to the run, or null when the operator says no.
export async function transmit(path, body) {
  try {
    return await post(path, { ...body, confirmed: false });
  } catch (error) {
    if (error.status !== 428 || !error.body?.plan) throw error;
    const plan = error.body.plan;
    const verb = plan.what === "sweep" ? "Sweep" : "Scan";
    const yes = await confirm({
      title: `${verb} ${plan.targets}?`,
      body: planBody(plan),
      confirmLabel: `${verb} ${plan.targets}`,
    });
    if (!yes) return null;
    return post(path, { ...body, confirmed: true });
  }
}

// -- shared pieces of the scan and sweep displays ------------------------------
export function stateWord(state) {
  if (state === "open") return h("span", { class: "state-open" }, "Open");
  if (state === "open|filtered") return "Open or filtered";
  return state;
}

export function resultsTable(rows, { hosts = false } = {}) {
  return table(
    [
      hosts ? { label: "Host", cell: (r) => (r.ip && r.ip !== r.host ? `${r.host} (${r.ip})` : r.host) } : null,
      { label: "Port", cell: (r) => String(r.port), num: true },
      { label: "State", cell: (r) => stateWord(r.state) },
      { label: "Service", cell: (r) => r.service ?? "-" },
      { label: "Product", cell: (r) => [r.product, r.version].filter(Boolean).join(" ") || "-" },
      { label: "Banner", cell: (r) => (r.banner ? h("span", { class: "banner-text", title: r.banner }, r.banner) : "-"), class: "mono" },
      { label: "Latency", cell: (r) => (r.latency_ms === null || r.latency_ms === undefined ? "-" : `${r.latency_ms.toFixed(1)} ms`), num: true },
    ].filter(Boolean),
    rows,
    { caption: "Results" },
  );
}

export function meter(done, total) {
  const fraction = total ? Math.min(1, done / total) : 0;
  const fill = h("div");
  // Set through the CSSOM, which the Content-Security-Policy allows; a style attribute it would not.
  fill.style.width = `${(fraction * 100).toFixed(1)}%`;
  return h("div", { class: "meter", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": String(total || 0), "aria-valuenow": String(done) }, fill);
}

export function runPicker(runs, selectedId, onPick, describe) {
  if (!runs.length) return h("p", { class: "muted" }, "None yet.");
  return h("ul", { class: "pick-list" },
    runs.map((run) => h("li", {},
      h("button", { type: "button", "aria-current": run.id === selectedId ? "true" : undefined, onclick: () => onPick(run) },
        h("span", { class: "pick-name" }, describe(run)),
        h("span", { class: "pick-meta" }, `Run ${run.id}, ${dateTime(run.started_at)}, ${runState(run)}`)))));
}

export function runState(run) {
  if (run.running) return "running";
  return { done: "done", cancelled: "stopped", failed: "failed" }[run.status] ?? run.status;
}

// -- the forms ---------------------------------------------------------------------
// The techniques the engine offers, the OT ones apart: they speak to the device itself.
export function techniqueOptions(techniques) {
  const option = (t) => h("option", { value: t.name }, t.name);
  const ot = techniques.filter((t) => t.ot);
  return [
    h("optgroup", { label: "Ports and services" }, techniques.filter((t) => !t.ot).map(option)),
    ot.length ? h("optgroup", { label: "OT protocols" }, ot.map(option)) : null,
  ];
}

export function numberOrNull(input) {
  const text = input.value.trim();
  if (!text) return null;
  const value = Number(text);
  return Number.isFinite(value) ? value : NaN;
}

export function invalid(input, message) {
  input.setAttribute("aria-invalid", "true");
  input.focus();
  toast(message, "problem");
  return false;
}
