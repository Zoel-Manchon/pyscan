// The displays, in the order of the display keys (Alt+1 to Alt+9, then Alt+0);
// any past the tenth are reached from the bar, with no key. A display with
// `needs` is left off the bar for roles without that permission.

import baseline from "./baseline.js";
import captures from "./captures.js";
import data from "./data.js";
import inventory from "./inventory.js";
import lab from "./lab.js";
import monitor from "./monitor.js";
import overview from "./overview.js";
import reports from "./reports.js";
import scan from "./scan.js";
import sensors from "./sensors.js";
import siem from "./siem.js";
import sweep from "./sweep.js";
import users from "./users.js";
import vulns from "./vulns.js";

export const SCREENS = [overview, monitor, inventory, baseline, sensors, captures, scan, sweep, siem, reports, lab, vulns, users, data];
