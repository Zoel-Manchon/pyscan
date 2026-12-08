// Talking to the engine: every request carries this session's key, and live
// updates arrive over one WebSocket that reconnects on its own.
//
// The key comes from a meta tag that only a signed-in page on this origin can
// read. It goes in a header on every /api request and as a subprotocol on the
// WebSocket, never in a URL. When the engine says the session has ended (a
// 401, or the socket closed as a policy violation), "signedout" is emitted and
// the frame takes the page back to the sign-in.

const KEY = document.querySelector('meta[name="pyscan-key"]')?.content ?? "";

export class ApiError extends Error {
  constructor(status, detail, body = null) {
    super(detail);
    this.status = status;
    this.body = body; // the engine's whole answer, e.g. the plan with a 428
  }
}

function describe(status, body) {
  if (body && typeof body.detail === "string") return body.detail;
  if (body && Array.isArray(body.detail)) {
    // pydantic: name the first field that failed and why.
    const first = body.detail[0];
    const where = (first.loc ?? []).filter((part) => part !== "body").join(" ");
    return `${where ? where + ": " : ""}${first.msg}.`;
  }
  if (status === 401) return "This window is no longer signed in.";
  return `The engine answered ${status}.`;
}

export async function request(method, path, body, { raw = false, signal } = {}) {
  const headers = { Authorization: `Bearer ${KEY}` };
  let payload;
  if (body instanceof Blob || body instanceof ArrayBuffer) {
    payload = body;
    headers["Content-Type"] = "application/octet-stream";
  } else if (body !== undefined) {
    payload = JSON.stringify(body);
    headers["Content-Type"] = "application/json";
  }
  let response;
  try {
    response = await fetch(`/api/v1${path}`, { method, headers, body: payload, signal, credentials: "same-origin" });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    throw new ApiError(0, "The engine is not answering. Is pyscan still running?");
  }
  if (raw) {
    if (response.status === 401) emit("signedout", {});
    if (!response.ok) throw new ApiError(response.status, describe(response.status, null));
    return response;
  }
  if (response.status === 401) emit("signedout", {});
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (!response.ok) throw new ApiError(response.status, describe(response.status, data), data);
  return data;
}

export const get = (path, options) => request("GET", path, undefined, options);
export const post = (path, body) => request("POST", path, body ?? {});
export const put = (path, body) => request("PUT", path, body);
export const patch = (path, body) => request("PATCH", path, body);
export const del = (path) => request("DELETE", path);

export function query(params) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) value.forEach((item) => search.append(key, item));
    else search.append(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

// -- live updates -----------------------------------------------------------
const listeners = new Map();

export function on(kind, handler) {
  if (!listeners.has(kind)) listeners.set(kind, new Set());
  listeners.get(kind).add(handler);
  return () => listeners.get(kind)?.delete(handler);
}

function emit(kind, data) {
  for (const handler of listeners.get(kind) ?? []) {
    try {
      handler(data);
    } catch (error) {
      console.error(error);
    }
  }
}

export const link = { connected: false };

export function connect() {
  let delay = 500;
  const open = () => {
    const scheme = location.protocol === "https:" ? "wss" : "ws";
    const socket = new WebSocket(`${scheme}://${location.host}/api/v1/events`, ["pyscan.v1", `bearer.${KEY}`]);
    socket.addEventListener("open", () => {
      delay = 500;
      link.connected = true;
      emit("link", { connected: true });
    });
    socket.addEventListener("message", (message) => {
      const frame = JSON.parse(message.data);
      if (frame.kind !== "batch") return;
      // Events were dropped while this window was busy: re-read the current state.
      if (frame.lagged) emit("resync", {});
      for (const event of frame.events) emit(event.kind, event.data);
    });
    socket.addEventListener("close", (event) => {
      // 1008: the engine ended the stream because the session itself ended.
      if (event.code === 1008) emit("signedout", {});
      if (link.connected) emit("link", { connected: false });
      link.connected = false;
      setTimeout(open, delay);
      delay = Math.min(delay * 2, 8000);
    });
  };
  open();
}

// -- the desktop window's native dialogs, when there is one --------------------
export function bridge() {
  return window.pywebview?.api ?? null;
}

export function whenBridge(timeout = 1500) {
  if (bridge()) return Promise.resolve(bridge());
  return new Promise((resolve) => {
    const done = () => resolve(bridge());
    window.addEventListener("pywebviewready", done, { once: true });
    setTimeout(done, timeout);
  });
}
