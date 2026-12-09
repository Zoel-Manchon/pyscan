// A file from the engine, saved through the browser: fetched with the window's
// key, handed over as a blob, never opened in this page.

import { request } from "./api.js";
import { h, problem } from "./dom.js";

export async function download(path, name) {
  try {
    const response = await request("GET", path, undefined, { raw: true });
    const url = URL.createObjectURL(await response.blob());
    const link = h("a", { href: url, download: name, hidden: true });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
    return true;
  } catch (error) {
    problem(error);
    return false;
  }
}
