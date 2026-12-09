/* Set up the demo console through its own UI, before the take.
 *
 * Run by boot.sh once the console is up:
 *   - forwards alarms to the stand-in SIEM (receivers.py, on this computer),
 *   - adds a webhook to the stand-in ticketing endpoint (same),
 *   - issues one enrollment token per demo sensor and prints "<name> <token>".
 * The tokens are single-use, valid for an hour, and only ever reach the sensor
 * processes boot.sh starts on this computer.
 *
 *   node demo/setup.cjs <launch-url-file> <siem-url> <webhook-url> name:site [name:site ...]
 */
const fs = require('fs');
const path = require('path');
const { chromium } = require(path.join(__dirname, 'node_modules', 'playwright'));

const [, , urlFile, siemUrl, hookUrl, ...wanted] = process.argv;
const launch = fs.readFileSync(urlFile, 'utf8').trim();

(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 1536, height: 864 } });
  page.setDefaultTimeout(15000);
  const open = async (screen) => {
    await page.goto(new URL(`#/${screen}`, page.url()).toString());
    await page.waitForTimeout(800);
  };
  await page.goto(launch, { waitUntil: 'domcontentloaded' });
  await page.waitForTimeout(1200);

  await open('siem');
  await page.locator('#siem-url').fill(siemUrl);
  await page.locator('#siem-format').selectOption('cef');
  await page.getByRole('button', { name: 'Add destination', exact: true }).click();
  await page.getByText(siemUrl).first().waitFor();

  await open('webhooks');
  await page.locator('#hook-url').fill(hookUrl);
  await page.getByRole('button', { name: 'Add webhook', exact: true }).click();
  await page.getByRole('button', { name: 'Add the webhook', exact: true }).click();
  await page.getByText('The signing secret, shown once.').waitFor();

  await open('sensors');
  for (const pair of wanted) {
    const [name, site] = pair.split(':');
    await page.locator('#sensor-name').fill(name);
    await page.locator('#sensor-site').fill(site);
    await page.getByRole('button', { name: 'Issue an enrollment token' }).click();
    // Issuing a credential is confirmed, like everything that changes who may connect.
    await page.getByRole('button', { name: 'Issue the token' }).click();
    const command = page.locator('pre.line-sent').last();
    await command.waitFor();
    const token = (await command.innerText()).match(/pyscan1\.[A-Za-z0-9_\-.]+/);
    if (!token) throw new Error(`no token in the command shown for ${name}`);
    console.log(`${name} ${token[0]}`);
    await page.getByRole('button', { name: 'Done, hide it' }).click();
    await page.waitForTimeout(500);
  }
  await browser.close();
})().catch((e) => {
  console.error(`setup: ${e.message.split('\n')[0]}`);
  process.exit(1);
});
