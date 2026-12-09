/* The demo's journey: one block per narration segment in segments.json.
 *
 * The console is the one boot.sh started: fresh data, two sensors reporting,
 * nothing else. The two diagrams are local pages in demo/cards/, shown in the
 * same browser so they sit inside the take, time-locked to the voice.
 *
 * Every block ends with `await until(B[i])`; anything optional goes through
 * glideTo, which logs a WARN and moves on instead of blowing the take.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { pathToFileURL } = require('url');

module.exports = async function run(api) {
  const { page, config, B, until, sleep, glideTo, slowWheel, setT0 } = api;
  const BASE = config.app.baseUrl;
  const launch = fs.readFileSync(path.resolve(__dirname, '..', config.app.launchUrlFile), 'utf8').trim();
  const card = (name) => pathToFileURL(path.join(__dirname, 'cards', `${name}.html`)).toString();

  // The sensors run on this computer and report its name: keep it out of the video.
  const host = os.hostname();
  await page.addInitScript((name) => {
    const swap = (node) => {
      if (node.nodeType === Node.TEXT_NODE && node.data.includes(name)) node.data = node.data.split(name).join('edge-01');
      node.childNodes && node.childNodes.forEach(swap);
    };
    new MutationObserver((list) => list.forEach((m) => {
      m.addedNodes.forEach(swap);
      if (m.type === 'characterData') swap(m.target);
    })).observe(document, { childList: true, subtree: true, characterData: true });
    document.addEventListener('DOMContentLoaded', () => swap(document.body));
  }, host);

  const open = async (screen) => {
    await page.goto(`${BASE}/#/${screen}`, { waitUntil: 'domcontentloaded' });
    await sleep(900);
  };
  const press = async (name, pause = 600) => {
    const button = page.getByRole('button', { name, exact: true }).first();
    await glideTo(button, 700);
    await sleep(pause);
    await button.click();
  };
  const point = async (locator, ms = 900, hold = 1200) => {
    await glideTo(locator.first(), ms);
    await sleep(hold);
  };

  // ---- pre-roll: sign in with the launch link, then the first diagram ----
  await page.goto(launch, { waitUntil: 'domcontentloaded', timeout: 45000 });
  await page.getByText('Overview').first().waitFor({ timeout: 15000 });
  await page.goto(card('architecture'), { waitUntil: 'load' });
  await sleep(800);
  setT0();

  // ---- 1. architecture ----
  await sleep(1500);
  await point(page.getByText('Sensor', { exact: true }), 900, 2500);
  await point(page.getByText('mutual TLS'), 800, 2000);
  await point(page.getByText('Analysts', { exact: true }), 900, 2500);
  await point(page.getByText('SIEM', { exact: true }), 900, 1200);
  await point(page.getByText('Webhooks', { exact: true }), 500, 800);
  await point(page.getByText('CMDB', { exact: true }), 500, 800);
  await point(page.getByText('Compliance', { exact: true }), 500, 800);
  await until(B[1]);

  // ---- 2. pipeline ----
  await page.goto(card('pipeline'), { waitUntil: 'load' });
  await sleep(1200);
  await point(page.getByText('Five OT protocols'), 900, 3000);
  await point(page.getByText('Rules', { exact: true }), 900, 1800);
  await point(page.getByText('Learned baseline'), 700, 1800);
  await point(page.getByText('Passive inventory'), 700, 1800);
  await point(page.getByText('One alarm'), 900, 2500);
  await until(B[2]);

  // ---- 3. learn the normal shift ----
  await open('lab');
  await sleep(1000);
  await press('Generate the lab captures');
  await sleep(2200);
  await press('Learn from the normal shift');
  await sleep(2500);
  await page.getByRole('link', { name: 'Open the baseline' }).first().click()
    .catch(() => open('baseline'));
  await sleep(1000);
  await point(page.getByText('Communication matrix'), 800, 1000);
  await point(page.locator('table.matrix td').first(), 900, 1100);
  await until(B[3]);

  // ---- 4. the attack ----
  await open('lab');
  await slowWheel(250, 800);
  await press('At capture speed', 300);
  await press('Replay the attack');
  // The console moves to the monitor; the attack lasts about 20 s at capture speed.
  await sleep(3000);
  await point(page.getByText('Alarms', { exact: true }), 900, 5000);
  await point(page.locator('.banner, header').getByText('Critical').first(), 900, 2500);
  await point(page.getByText(/ATT&CK/).first(), 900, 1500);
  await until(B[4]);

  // ---- 5. deviations on the baseline ----
  await open('baseline');
  await sleep(800);
  await point(page.locator('table.matrix td.deviation, table.matrix td .dev, table.matrix td:has-text("◆")'), 900, 2500);
  await point(page.getByText('Deviations to review'), 900, 1500);
  await point(page.getByText(/engineering|never wrote/i), 900, 2500);
  await point(page.getByRole('button', { name: 'Accept', exact: true }), 900, 2500);
  await until(B[5]);

  // ---- 6. the passive inventory ----
  await open('inventory');
  await sleep(800);
  await point(page.getByText('10.10.30.21', { exact: true }), 900, 600);
  await page.getByText('10.10.30.21', { exact: true }).first().click().catch(() => {});
  await sleep(1200);
  await point(page.getByText('Firmware', { exact: true }).last(), 900, 2000);
  await point(page.getByText('Passive', { exact: true }), 700, 2000);
  await point(page.getByText('Changes', { exact: true }).last(), 900, 2000);
  await until(B[6]);

  // ---- 7. advisories ----
  await open('lab');
  await slowWheel(700, 900);
  await press('Import the practice feed');
  await sleep(1800);
  await open('vulns');
  await sleep(600);
  await point(page.getByText(/^CVE-0000-5580$/), 900, 1500);
  await point(page.getByText(/^Exploited/), 900, 3000);
  await until(B[7]);

  // ---- 8. respond: a task, then the report ----
  await open('monitor');
  await sleep(800);
  await press('Create task', 600);
  await sleep(2500);
  await point(page.getByText('Owner', { exact: true }), 700, 1000);
  await open('reports');
  await press('Write the report');
  await sleep(2500);
  await slowWheel(600, 2400);
  await until(B[8]);

  // ---- 9. integrations ----
  await open('siem');
  await sleep(800);
  await point(page.getByText('udp://127.0.0.1:5514').first(), 800, 1800);
  await point(page.getByText(/^CEF$/).first(), 600, 900);
  await open('webhooks');
  await sleep(500);
  await point(page.getByText('http://127.0.0.1:8799/tickets').first(), 800, 1200);
  await point(page.getByText(/^Delivered/).first(), 600, 1200);
  await until(B[9]);

  // ---- 10. compliance ----
  await open('compliance');
  await sleep(800);
  await point(page.getByText('Not measured').nth(1), 900, 2500);
  await point(page.getByText('Partial').nth(1), 900, 2000);
  await page.getByRole('button', { name: 'NIS2 Article 21' }).first().click()
    .catch(() => page.getByText('NIS2 Article 21').first().click().catch(() => {}));
  await sleep(1500);
  await until(B[10]);

  // ---- 11. the fleet, two-factor, the audit chain ----
  await open('sensors');
  await sleep(400);
  await point(page.getByText('pump-house', { exact: true }), 800, 1000);
  await press('Control', 300);
  await sleep(1100);
  await press('Next', 300);
  await sleep(1700);
  await page.keyboard.press('Escape');
  await sleep(500);
  await open('users');
  await page.getByText('Two-factor sign-in').first().scrollIntoViewIfNeeded().catch(() => {});
  await point(page.getByText('Required of'), 800, 1200);
  await open('data');
  await page.getByText('Audit log integrity').first().scrollIntoViewIfNeeded().catch(() => {});
  await point(page.getByText(/The chain holds/), 900, 2000);
  await until(B[11]);

  // ---- 12. close ----
  await open('overview');
  await sleep(1500);
  await until(B[12]);

  // hold past the end of the narration, for the fade
  await until(B[B.length - 1] + 1.2);
};
