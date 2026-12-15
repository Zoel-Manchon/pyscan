# The README's diagrams

Each diagram in the main README is a small HTML page here, drawn in the
console's own visual language: grey while things are normal, red only for
what raises an alarm, the same DIN type. Each one is rendered twice, for
GitHub's light and dark themes, and the README picks one with `<picture>`.

| Page | Shown in |
| --- | --- |
| `deployment.html` | The console |
| `two-products.html` | Two products, one core |
| `architecture.html` | Architecture |
| `scan-flow.html` | How a scan flows |
| `detection-flow.html` | How detection flows |
| `purdue.html` | Where it sits on an OT network |

## Changing one

1. Edit the page. Boxes are ordinary HTML using the classes in
   `diagram.css` (`.zone`, `.plate`, `.chip`, `.tag`, and `.alarm` for red);
   the arrows are listed at the bottom of each page, by the ids of the boxes
   they join, and `diagram.js` draws them.
2. Open it in a browser to look at it. Add `?theme=dark` to the address for
   the dark version.
3. Render it, and commit the page and its two PNGs together:

```bash
(cd demo && npm ci)                         # once: Playwright, shared with the demo
node docs/diagrams/render.cjs               # every diagram
node docs/diagrams/render.cjs purdue        # or only the ones named
```

The PNGs are 1920 pixels wide, twice the 960 the README shows them at, so
they stay sharp on high-density screens.

Render on Windows, or on a machine with Bahnschrift and Cascadia Mono
installed. Elsewhere the pages fall back to other fonts and the text wraps
differently, so look at the result before committing it.

When a diagram changes what it claims, check the claim in the code first, and
keep the image's `alt` text in the README in step with it.
