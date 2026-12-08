// The displays, in the order of the display keys (Alt+1 to Alt+9, then Alt+0).

import baseline from "./baseline.js";
import captures from "./captures.js";
import inventory from "./inventory.js";
import lab from "./lab.js";
import monitor from "./monitor.js";
import overview from "./overview.js";
import reports from "./reports.js";
import scan from "./scan.js";
import siem from "./siem.js";
import sweep from "./sweep.js";

export const SCREENS = [overview, monitor, inventory, baseline, captures, scan, sweep, siem, lab, reports];
