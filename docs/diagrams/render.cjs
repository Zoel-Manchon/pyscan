/* Render the README's diagrams: every docs/diagrams/*.html, in GitHub's light
 * and dark themes, to docs/diagrams/png/NAME-light.png and NAME-dark.png at
 * twice their size.
 *
 *   (cd demo && npm ci)              # once: Playwright, shared with the demo
 *   node docs/diagrams/render.cjs    # all of them
 *   node docs/diagrams/render.cjs deployment purdue
 */
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { chromium } = require(path.join(__dirname, '..', '..', 'demo', 'node_modules', 'playwright'));

const HERE = __dirname;
const OUT = path.join(HERE, 'png');
const wanted = process.argv.slice(2);
const names = fs.readdirSync(HERE)
  .filter((f) => f.endsWith('.html'))
  .map((f) => f.slice(0, -5))
  .filter((n) => !wanted.length || wanted.includes(n));

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1000, height: 800 }, deviceScaleFactor: 2 });
  for (const name of names) {
    for (const theme of ['light', 'dark']) {
      const url = `${pathToFileURL(path.join(HERE, `${name}.html`))}?theme=${theme}`;
      await page.goto(url, { waitUntil: 'load' });
      await page.waitForFunction(() => window.diagramReady === true, null, { timeout: 10000 });
      const target = path.join(OUT, `${name}-${theme}.png`);
      await page.locator('.canvas').screenshot({ path: target, omitBackground: true });
      console.log(path.relative(process.cwd(), target));
    }
  }
  await browser.close();
})().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
