/* Connectors for the README's diagrams, drawn from where the plates actually are.
 *
 * A diagram lays its plates out with CSS and lists its wires:
 *
 *   wires([
 *     { from: "sensor-a", to: "console", label: "mutual TLS" },
 *     { from: "rogue", to: "plc", kind: "alarm", out: "top", in: "right" },
 *   ]);
 *
 * from/to   element ids
 * out/in    the side a wire leaves and enters by: left, right, top or bottom
 *           (default: right and left)
 * at/to_at  where along that side, 0 to 1 (default 0.5)
 * kind      "" (a flow), "quiet" (dashed: implements, mirrors) or "alarm"
 * arrow     false for a plain line
 * label     text at the wire's midpoint; label_at moves it along (0 to 1)
 *
 * The theme comes from ?theme=dark or ?theme=light; render.cjs waits for
 * window.diagramReady.
 */
(function () {
  const theme = new URLSearchParams(location.search).get("theme") || "light";
  document.documentElement.dataset.theme = theme;

  const NORMAL = { left: [-1, 0], right: [1, 0], top: [0, -1], bottom: [0, 1] };

  function anchor(el, side, at, origin) {
    const r = el.getBoundingClientRect();
    const x0 = r.left - origin.left, y0 = r.top - origin.top;
    const f = at ?? 0.5;
    switch (side) {
      case "left": return [x0, y0 + r.height * f];
      case "right": return [x0 + r.width, y0 + r.height * f];
      case "top": return [x0 + r.width * f, y0];
      case "bottom": return [x0 + r.width * f, y0 + r.height];
      default: throw new Error(`no side ${side}`);
    }
  }

  function point(p0, c1, c2, p1, t) {
    const u = 1 - t;
    return [0, 1].map((i) => u * u * u * p0[i] + 3 * u * u * t * c1[i] + 3 * u * t * t * c2[i] + t * t * t * p1[i]);
  }

  window.wires = function (list) {
    const canvas = document.querySelector(".canvas");
    const origin = canvas.getBoundingClientRect();
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "wires");
    const defs = document.createElementNS(ns, "defs");
    for (const [id, colour] of [["arrow", "var(--steel)"], ["arrow-alarm", "var(--critical)"]]) {
      const m = document.createElementNS(ns, "marker");
      m.setAttribute("id", id);
      m.setAttribute("viewBox", "0 0 10 10");
      m.setAttribute("refX", "9");
      m.setAttribute("refY", "5");
      m.setAttribute("markerWidth", "7");
      m.setAttribute("markerHeight", "7");
      m.setAttribute("orient", "auto-start-reverse");
      m.setAttribute("markerUnits", "userSpaceOnUse");
      const tip = document.createElementNS(ns, "path");
      tip.setAttribute("d", "M 0 0 L 10 5 L 0 10 z");
      tip.style.fill = colour;
      m.append(tip);
      defs.append(m);
    }
    svg.append(defs);

    for (const w of list) {
      const a = document.getElementById(w.from), b = document.getElementById(w.to);
      if (!a || !b) throw new Error(`wire ${w.from} -> ${w.to}: no such element`);
      const out = w.out || "right", inn = w.in || "left";
      const p0 = anchor(a, out, w.at, origin), p1 = anchor(b, inn, w.to_at, origin);
      const span = Math.hypot(p1[0] - p0[0], p1[1] - p0[1]);
      const pull = w.pull ?? Math.max(18, Math.min(90, span * 0.45));
      const c1 = [p0[0] + NORMAL[out][0] * pull, p0[1] + NORMAL[out][1] * pull];
      const c2 = [p1[0] + NORMAL[inn][0] * pull, p1[1] + NORMAL[inn][1] * pull];
      const path = document.createElementNS(ns, "path");
      path.setAttribute("d", `M ${p0} C ${c1} ${c2} ${p1}`);
      if (w.kind) path.setAttribute("class", w.kind);
      if (w.arrow !== false) path.setAttribute("marker-end", `url(#${w.kind === "alarm" ? "arrow-alarm" : "arrow"})`);
      svg.append(path);
      if (w.label) {
        const [x, y] = point(p0, c1, c2, p1, w.label_at ?? 0.5);
        const label = document.createElement("div");
        label.className = `wire-label${w.kind === "alarm" ? " alarm" : ""}`;
        label.textContent = w.label;
        label.style.left = `${x + (w.dx || 0)}px`;
        label.style.top = `${y + (w.dy || 0)}px`;
        canvas.append(label);
      }
    }
    canvas.prepend(svg);
  };

  window.diagram = function (list) {
    document.fonts.ready.then(() => {
      window.wires(list);
      window.diagramReady = true;
    });
  };
})();
