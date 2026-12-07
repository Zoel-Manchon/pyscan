// Building the page. Every string goes in as a text node: device text (a
// banner, a hostname, a Modbus identity) is chosen by whoever controls the
// device, so nothing here ever parses a string as HTML.

export function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = String(value);
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
    else if (key === "value") node.value = value;
    else if (key === "checked" || key === "disabled" || key === "selected" || key === "hidden") node[key] = Boolean(value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  append(node, children);
  return node;
}

export function append(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function clear(node) {
  while (node.firstChild) node.firstChild.remove();
  return node;
}

export function replace(node, ...children) {
  clear(node);
  return append(node, children);
}

// -- severity: colour, shape and word, always together ------------------------
export const PRIORITIES = ["CRITICAL", "HIGH", "MEDIUM", "INFO"];
export const SHAPE = { CRITICAL: "◆", HIGH: "▲", MEDIUM: "▼", INFO: "○" };
export const WORD = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", INFO: "Info" };
const STATE_WORD = { new: "new", acknowledged: "acknowledged", closed: "closed" };

export function severityBadge(severity, state = "new") {
  return h(
    "span",
    { class: `sev ${severity} ${state}`, title: `${WORD[severity] ?? severity} priority, ${STATE_WORD[state] ?? state}` },
    h("span", { class: "sev-shape", "aria-hidden": "true" }, SHAPE[severity] ?? "?"),
    WORD[severity] ?? severity,
  );
}

// The shape and the colour, with the word or (in a column the word heads) a figure.
export function severityText(severity, text = WORD[severity] ?? severity) {
  return h("span", { class: `sevtext ${severity}` }, `${SHAPE[severity] ?? ""} ${text}`);
}

// -- figures and times ---------------------------------------------------------
const numbers = new Intl.NumberFormat("en-GB");

export const count = (n) => numbers.format(n ?? 0);

export function plural(n, noun, many = `${noun}s`) {
  return `${count(n)} ${n === 1 ? noun : many}`;
}

export function bytes(n) {
  if (n === null || n === undefined) return "-";
  const units = ["B", "KiB", "MiB", "GiB"];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit ? value.toFixed(1) : value} ${units[unit]}`;
}

const pad = (n) => String(n).padStart(2, "0");

export function clock(ts) {
  if (!ts) return "--:--:--";
  const d = new Date(ts * 1000);
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
}

export function dateTime(ts) {
  if (!ts) return "-";
  const d = new Date(ts * 1000);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${clock(ts)}`;
}

export function ago(ts) {
  if (!ts) return "never";
  const seconds = Math.max(0, Date.now() / 1000 - ts);
  if (seconds < 60) return `${Math.round(seconds)} s ago`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  return `${Math.round(seconds / 3600)} h ago`;
}

export function endpoint(ip, port) {
  if (!ip) return "-";
  if (port === null || port === undefined) return ip;
  return ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

// -- building blocks -------------------------------------------------------------
export function field(label, control, hint) {
  return h("label", { class: "field" }, h("span", {}, label), control, hint ? h("span", { class: "hint" }, hint) : null);
}

export function empty(title, text, ...actions) {
  return h("div", { class: "empty" }, h("strong", {}, title), text ? h("span", {}, text) : null,
    actions.length ? h("div", { class: "row center" }, actions) : null);
}

export function table(columns, rows, { onSelect, selected, caption } = {}) {
  const head = h("thead", {}, h("tr", {}, columns.map((c) => h("th", { scope: "col", class: c.num ? "num" : "" }, c.label))));
  const body = h("tbody");
  for (const row of rows) {
    const tr = h("tr", {
      class: onSelect ? "clickable" : "",
      tabindex: onSelect ? "0" : undefined,
      "aria-selected": selected && selected(row) ? "true" : undefined,
    });
    for (const c of columns) {
      const value = c.cell ? c.cell(row) : row[c.key];
      tr.append(h("td", { class: [c.num ? "num" : "", c.class ?? ""].join(" ").trim() }, value ?? "-"));
    }
    if (onSelect) {
      tr.addEventListener("click", () => onSelect(row, tr));
      tr.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onSelect(row, tr);
        }
      });
    }
    body.append(tr);
  }
  return h("div", { class: "table-wrap" }, h("table", {}, caption ? h("caption", { class: "visually-hidden" }, caption) : null, head, body));
}

export function select(options, value, props = {}) {
  return h("select", props, options.map((o) => {
    const [optionValue, label, extra] = Array.isArray(o) ? o : [o, o, {}];
    return h("option", { value: optionValue, selected: optionValue === value, ...(extra ?? {}) }, label);
  }));
}

export function segmented(options, value, onChange, label) {
  const group = h("div", { class: "segmented", role: "group", "aria-label": label });
  const buttons = options.map(([key, text]) =>
    h("button", {
      type: "button",
      "aria-pressed": key === value ? "true" : "false",
      onclick: () => {
        buttons.forEach((b) => b.setAttribute("aria-pressed", b === button(key) ? "true" : "false"));
        onChange(key);
      },
      dataset: { key },
    }, text),
  );
  const button = (key) => buttons.find((b) => b.dataset.key === key);
  append(group, buttons);
  return group;
}

// -- toasts and the confirmation dialog -------------------------------------------
export function toast(message, kind = "info") {
  const box = document.getElementById("toasts");
  const node = h("div", { class: `toast ${kind === "problem" ? "problem" : ""}` }, message);
  box.append(node);
  setTimeout(() => node.remove(), kind === "problem" ? 9000 : 5000);
}

export function problem(error) {
  toast(error?.message ?? String(error), "problem");
}

// Resolves true only when the operator presses the confirming button.
export function confirm({ title, body, confirmLabel, cancelLabel = "Cancel" }) {
  const dialog = document.getElementById("confirm");
  return new Promise((resolve) => {
    const cancel = h("button", { type: "button", value: "cancel", autofocus: true }, cancelLabel);
    const ok = h("button", { type: "button", class: "primary", value: "ok" }, confirmLabel);
    replace(
      dialog,
      h("div", { class: "confirm-body" }, h("h2", { id: "confirm-title" }, title), body),
      h("div", { class: "confirm-foot" }, cancel, ok),
    );
    const finish = (answer) => {
      dialog.close();
      resolve(answer);
    };
    cancel.addEventListener("click", () => finish(false));
    ok.addEventListener("click", () => finish(true));
    dialog.addEventListener("cancel", () => resolve(false), { once: true });
    dialog.showModal();
    cancel.focus();
  });
}

export function busy(button, promise) {
  button.disabled = true;
  return promise.finally(() => {
    button.disabled = false;
  });
}
