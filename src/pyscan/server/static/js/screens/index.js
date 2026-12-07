// The displays, in the order of the display keys (Alt+1, Alt+2, ...).

import captures from "./captures.js";
import monitor from "./monitor.js";
import overview from "./overview.js";
import scan from "./scan.js";
import sweep from "./sweep.js";

export const SCREENS = [overview, monitor, captures, scan, sweep];
