// One console, many plants. Once sensors report from other sites, the
// inventory, the baseline and the alarms each belong to a site. The picker
// shows only when there is more than one, and the choice holds for the whole
// session, so moving between displays keeps looking at the same plant.

import { get } from "./api.js";
import { h, replace } from "./dom.js";

const KEY = "pyscan.site";

function remembered() {
  try {
    return sessionStorage.getItem(KEY);
  } catch {
    return null; // storage refused: the picker still works, it just forgets
  }
}

function remember(name) {
  try {
    sessionStorage.setItem(KEY, name);
  } catch {
    // as above
  }
}

export function siteLabel(site) {
  return site.local ? `${site.name} (this console)` : site.name;
}

// `onChange(site)` receives the chosen site's entry: {name, local, sensors, connected, baseline}.
// `refresh()` reloads the list and resolves to the site in use, keeping the choice when it still exists.
export function sitePicker(onChange) {
  const control = h("select", { "aria-label": "Site" });
  const picker = {
    node: h("label", { class: "site-pick", hidden: true }, h("span", {}, "Site"), control),
    sites: [],
    current: null,
  };
  control.addEventListener("change", () => {
    picker.current = picker.sites.find((s) => s.name === control.value) ?? picker.sites[0];
    remember(picker.current.name);
    onChange(picker.current);
  });
  picker.refresh = async () => {
    const sites = await get("/sites");
    const wanted = picker.current?.name ?? remembered();
    picker.sites = sites;
    picker.current = sites.find((s) => s.name === wanted) ?? sites[0];
    replace(control, sites.map((s) => h("option", { value: s.name, selected: s === picker.current }, siteLabel(s))));
    picker.node.hidden = sites.length < 2;
    return picker.current;
  };
  return picker;
}

// The site a live event is about: events from this console's own runs name none.
export function eventSite(event, sites) {
  return event?.site ?? sites.find((s) => s.local)?.name;
}
