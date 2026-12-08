// Alarms that are not the rules' own: deviations from the learned baseline
// and changes in the inventory, wherever they are shown.
//
// Accepting a deviation changes the baseline, so it goes like a scan: the
// engine first answers 428 with what would change, the operator reads it,
// and only a confirmed request writes the new version. The engine audits who
// accepted what.

import { post } from "./api.js";
import { confirm, h, plural } from "./dom.js";

// The classes of operation the matrix keeps, with the letter a matrix cell shows.
export const OPS = {
  read: ["R", "Read"],
  write: ["W", "Write"],
  program: ["P", "Program transfer"],
  "mode change": ["M", "Mode change"],
  diagnostics: ["D", "Diagnostics"],
  other: ["C", "Connection or other"],
};

// The ones that change the process or the logic: drawn stronger than a read.
export const STRONG_OPS = new Set(["write", "program", "mode change"]);

export function opWord(op) {
  return OPS[op]?.[1] ?? op;
}

// Who talked to whom. An inventory change is about one device and has no destination.
export function route(alert) {
  return alert.dst ? [alert.src, h("span", { class: "arrow" }, " to "), alert.dst] : [alert.src];
}

export function routeText(alert) {
  return alert.dst ? `${alert.src} → ${alert.dst}` : alert.src;
}

export function kindTag(alert) {
  if (alert.category === "deviation") {
    return h("span", { class: "tag", title: "Departs from the learned baseline" }, "Baseline");
  }
  if (alert.category === "asset") {
    return h("span", { class: "tag", title: "A device appeared or changed" }, "Inventory");
  }
  return null;
}

// What an accept did, for the toast: the version, and the alarms it closed.
export function acceptedText(done) {
  const closed = done.closed?.length ?? 0;
  const alarms = closed > 1 ? `${plural(closed, "alarm")} closed` : "the alarm is closed";
  if (!done.added) return `Version ${done.version} already allows this: ${alarms}.`;
  return closed > 1 ? `Accepted into version ${done.version}; ${alarms}.` : `Accepted into version ${done.version}.`;
}

// Resolves to {version, added, closed}, or null when the operator says no. When
// an earlier accept already added the edge the engine just closes the alarms,
// with no question to ask.
export async function acceptDeviation(alertId) {
  try {
    return await post(`/alerts/${alertId}/accept`, { confirmed: false });
  } catch (error) {
    if (error.status !== 428 || !error.body?.plan) throw error;
    const plan = error.body.plan;
    const edge = plan.edge;
    const yes = await confirm({
      title: `Accept into version ${plan.to_version}?`,
      body: [
        h("p", {}, "From now on the baseline allows this, and the monitor no longer raises it."),
        h("dl", { class: "facts" },
          h("dt", {}, "Source"), h("dd", {}, edge.src),
          h("dt", {}, "Destination"), h("dd", {}, edge.dst),
          h("dt", {}, "Protocol"), h("dd", {}, edge.protocol),
          h("dt", {}, "Operation"), h("dd", {}, opWord(edge.op)),
          h("dt", {}, "Alarm"), h("dd", {}, plan.summary),
          plan.site ? [h("dt", {}, "Site"), h("dd", {}, plan.site)] : null,
          h("dt", {}, "Baseline"), h("dd", {}, `Version ${plan.from_version} is kept as it is; version ${plan.to_version} adds this.`),
          plan.closes > 1 ? [h("dt", {}, "Closes"), h("dd", {}, `${plural(plan.closes, "open alarm")} for this pair and operation`)] : null),
        h("div", { class: "caution", role: "note" },
          h("strong", {}, "Accept only what someone planned. "),
          "If nobody can say who made this change, leave it as an alarm and find out."),
        h("p", { class: "hint" }, "The audit log records who accepted it, and when. The alarm closes, with any other open alarm for the same pair and operation."),
      ],
      confirmLabel: `Accept into version ${plan.to_version}`,
    });
    if (!yes) return null;
    return post(`/alerts/${alertId}/accept`, { confirmed: true });
  }
}
