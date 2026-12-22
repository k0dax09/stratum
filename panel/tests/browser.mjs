import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { chromium } from 'playwright-core';

const url = 'http://127.0.0.1:4174';
const token = 'a'.repeat(64);
const key = 'browser-fixture-check';
const folder = resolve('.cache/browser-run');
for (const sub of ['tmp', 'home', 'cache']) mkdirSync(resolve(folder, sub), { recursive: true });
for (const sub of ["new", "pending", "completed", "attachments"]) {
  mkdirSync(resolve(folder, "home/.config/chromium/Crash Reports", sub), { recursive: true });
}
// The Linux Unix-socket limit is shorter than this worktree’s absolute path.
// This alias still resolves to the fixture directory inside the panel.
const browserTmp = `/proc/${process.pid}/cwd/.cache/browser-run/tmp`;
const env = {
  ...process.env, STRATUM_PANEL_FIXTURE: '1', STRATUM_PANEL_API_PORT: '4192',
  TMPDIR: resolve(folder, 'tmp'), HOME: resolve(folder, 'home'), XDG_CACHE_HOME: resolve(folder, 'cache'),
};
const children = [
  spawn(process.execPath, ['tests/fixture.mjs'], { stdio: 'ignore', env }),
  spawn(process.execPath, ['node_modules/vite/bin/vite.js'], { stdio: 'ignore', env }),
];
let browser;
try {
  for (let i = 0; i < 60; i++) {
    if (children.some((p) => p.exitCode !== null)) throw new Error('Fixture or panel failed to start; check local ports 4174/4192');
    try {
      const r = await fetch(url + '/v1/groups', { headers: { Authorization: 'Bearer ' + token } });
      if (r.ok && (await r.json()).includes('classroom')) break;
    } catch {}
    if (i === 59) throw new Error('Fixture readiness timeout');
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  const headers = { Authorization: 'Bearer ' + token };
  const relay = await fetch(url + '/v1/groups', { headers: { ...headers, Cookie: 'must-not-leave-panel=1' } });
  assert.equal(relay.status, 200);
  assert.equal(relay.headers.get('set-cookie'), null);
  const crossOrigin = await fetch(url + '/v1/groups', { headers: { ...headers, Origin: 'http://unrelated.invalid' } });
  assert.equal(crossOrigin.status, 403);
  const mutation = await fetch(url + '/v1/tasks', {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json', 'Idempotency-Key': key },
    body: JSON.stringify({ group: 'classroom', action: { type: 'package_list_install', packages: ['bash'] } }),
  });
  assert.equal(mutation.status, 400);
  const hidden = await fetch(url + '/v1/events?group=classroom', { headers });
  assert.equal(hidden.status, 405);

  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH ?? '/usr/bin/chromium',
    env: { ...env, TMPDIR: browserTmp }, chromiumSandbox: true, headless: true,
  });
  const context = await browser.newContext({ viewport: { width: 1360, height: 900 } });
  const page = await context.newPage();
  await page.goto(url);
  await page.getByText('Тестовый стенд · вымышленные данные').waitFor();
  await page.getByLabel('Ключ Stratum').fill('c'.repeat(64));
  await page.getByRole('button', { name: 'Подключиться' }).click();
  await page.getByRole('alert').filter({ hasText: 'Ключ не принят' }).waitFor();
  await page.getByLabel('Ключ Stratum').fill(token);
  await page.getByRole('button', { name: 'Подключиться' }).click();
  await page.getByRole('navigation', { name: 'Группы устройств' }).getByRole('button', { name: 'classroom' }).waitFor();
  await page.getByText('Не выходило на связь').waitFor();
  await page.getByRole('button', { name: 'pc-01', exact: true }).click();
  await page.getByText('QEMU TCG CPU').waitFor();
  await page.getByText('Установлен · 5.2.15-alt1').waitFor();
  await page.getByText('Ошибка чтения базы пакетов').waitFor();
  await page.screenshot({ path: resolve(folder, 'desktop.png'), fullPage: true });
  await page.getByRole('button', { name: 'pc-02', exact: true }).click();
  await page.getByText('Отчёта инвентаризации пока нет.').waitFor();
  await page.getByLabel('Имя пакета').fill('coreutils');
  await page.getByRole('button', { name: 'Проверить пакет' }).click();
  await page.getByText(/Задание №4 принято/).waitFor();
  await page.getByText('coreutils', { exact: true }).first().waitFor();
  await page.getByRole('button', { name: 'workshop' }).click();
  await page.getByText('Заданий пока нет.').waitFor();
  await page.getByText('Давно не было связи').waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'classroom' }).click();
  await page.getByRole('button', { name: 'pc-01', exact: true }).click();
  await page.getByText('QEMU TCG CPU').waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.screenshot({ path: resolve(folder, 'mobile.png'), fullPage: true });
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
  assert.deepEqual(await context.cookies(), []);
  await page.getByRole('button', { name: 'Выйти' }).click();
  await page.getByRole('button', { name: 'Подключиться' }).waitFor();
  await page.getByLabel('Ключ Stratum').fill('b'.repeat(64));
  await page.getByRole('button', { name: 'Подключиться' }).click();
  await page.getByRole('button', { name: 'pc-01', exact: true }).waitFor();
  await page.getByLabel('Имя пакета').fill('bash');
  await page.getByRole('button', { name: 'Проверить пакет' }).click();
  await page.getByRole('alert').filter({ hasText: 'нет доступа' }).waitFor();
  await context.close();
  console.log('PASS: fixture desktop/mobile; session, groups, inventory, queued package job, viewer denied; loopback relay allowlist/no cookies');
} finally {
  await browser?.close();
  for (const child of children) child.kill();
}
