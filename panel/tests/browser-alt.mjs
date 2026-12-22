import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { chromium } from 'playwright-core';

const repo = realpathSync('..');
const target = resolve(repo, 'core/target');
const binary = realpathSync(process.argv[2] ?? '');
const store = realpathSync(process.env.STRATUM_ALT_PODMAN_STORE ?? '');
assert.ok(binary.startsWith(target + '/') && store.startsWith(target + '/'));
const work = mkdtempSync(resolve('.cache', 'alt-live-'));
for (const sub of ['state', 'tmp', 'home/.config/chromium/Crash Reports/new', 'home/.config/chromium/Crash Reports/pending', 'home/.config/chromium/Crash Reports/completed', 'home/.config/chromium/Crash Reports/attachments', 'cache']) {
  mkdirSync(resolve(work, sub), { recursive: true });
}
const admin = randomBytes(32).toString('hex');
const operator = randomBytes(32).toString('hex');
const agent = randomBytes(32).toString('hex');
const name = 'stratum-panel-' + randomBytes(6).toString('hex');
const backend = 'http://127.0.0.1:4193';
const frontend = 'http://127.0.0.1:4174';
const pod = ['--root', store + '/root', '--runroot', store + '/run', '--storage-driver=vfs'];
const podEnv = { ...process.env, TMPDIR: store + '/tmp', XDG_RUNTIME_DIR: store + '/xdg', XDG_CONFIG_HOME: store + '/cfg' };
const env = { ...process.env, STRATUM_PANEL_FIXTURE: '0', STRATUM_PANEL_API_PORT: '4193', HOME: resolve(work, 'home'), XDG_CACHE_HOME: resolve(work, 'cache'), TMPDIR: resolve(work, 'tmp') };

async function request(route, token, body, key) {
  const headers = { Authorization: 'Bearer ' + token };
  if (body) headers['Content-Type'] = 'application/json';
  if (key) headers['Idempotency-Key'] = key;
  return fetch(backend + route, { method: body ? 'POST' : 'GET', headers, body: body && JSON.stringify(body) });
}
async function prepare(route, body, key) {
  const response = await request(route, admin, body, key);
  assert.equal(response.status, 201, route);
}
function pollAgent() {
  const run = spawnSync('podman', [...pod, 'exec', '--env', 'STRATUM_CORE_AGENT_TOKEN',
    '--env', 'STRATUM_CORE_URL=' + backend, '--env', 'STRATUM_CORE_AGENT_DB=/state/agent.sqlite',
    '--env', 'STRATUM_CORE_PACKAGE_GRANT=package.read', '--env', 'STRATUM_CORE_INVENTORY_GRANT=inventory.read',
    name, '/opt/stratum-core', 'agent-once'], { env: { ...podEnv, STRATUM_CORE_AGENT_TOKEN: agent }, stdio: 'ignore' });
  assert.equal(run.status, 0, 'ALT agent-once');
}

const guest = spawn('podman', [...pod, 'run', '--rm', '--pull=never', '--name', name,
  '--network=host', '--userns=keep-id', '--user', `${process.getuid()}:${process.getgid()}`,
  '--cap-drop=all', '--security-opt=no-new-privileges', '-v', `${binary}:/opt/stratum-core:ro`,
  '-v', `${resolve(work, 'state')}:/state:rw`, '--env', 'STRATUM_CORE_ADMIN_TOKEN',
  '--env', 'STRATUM_CORE_BIND=127.0.0.1:4193', '--env', 'STRATUM_CORE_DB=/state/server.sqlite',
  'localhost/stratum-a1-p11', '/opt/stratum-core', 'server'],
  { env: { ...podEnv, STRATUM_CORE_ADMIN_TOKEN: admin }, stdio: 'ignore' });
const vite = spawn(process.execPath, ['node_modules/vite/bin/vite.js'], { stdio: 'ignore', env });
let browser;
try {
  for (let i = 0; i < 60; i++) {
    if (guest.exitCode !== null || vite.exitCode !== null) throw new Error('Test guest or Vite stopped before readiness');
    try { if ((await request('/v1/groups', admin)).ok && (await fetch(frontend)).ok) break; } catch {}
    if (i === 59) throw new Error('ALT/Vite readiness timeout');
    await new Promise((r) => setTimeout(r, 200));
  }
  const release = spawnSync('podman', [...pod, 'exec', name, '/usr/bin/grep', '-E', '^ALT_BRANCH_ID="?p11"?$', '/etc/os-release'], { env: podEnv, stdio: 'inherit' });
  assert.equal(release.status, 0);
  await prepare('/v1/groups', { id: 'panel-alt' });
  await prepare('/v1/groups', { id: 'control-alt' });
  await prepare('/v1/devices', { id: 'pc-alt-test', group: 'panel-alt', token: agent });
  await prepare('/v1/operators', { id: 'operator-alt-test', group: 'panel-alt', token: operator, role: 'operator' });
  assert.equal((await request('/v1/devices?group=control-alt', operator)).status, 403);
  await prepare('/v1/tasks', { group: 'panel-alt', action: { type: 'inventory' } }, 'alt-inventory');
  pollAgent();
  browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH ?? '/usr/bin/chromium', chromiumSandbox: true, headless: true,
    env: { ...env, TMPDIR: `/proc/${process.pid}/cwd/.cache/${work.split('/').at(-1)}/tmp` },
  });
  const page = await browser.newPage({ viewport: { width: 1280, height: 840 } });
  await page.goto(frontend);
  await page.getByLabel('Ключ Stratum').fill(operator);
  await page.getByRole('button', { name: 'Подключиться' }).click();
  await page.getByRole('button', { name: 'pc-alt-test', exact: true }).click();
  await page.getByText('altlinux 11', { exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'control-alt', exact: true }).count(), 0);
  await page.getByLabel('Имя пакета').fill('bash');
  await page.getByRole('button', { name: 'Проверить пакет' }).click();
  await page.getByText(/Задание №2 принято/).waitFor();
  const check = page.getByRole('row').filter({ hasText: 'Проверка пакета' });
  await check.getByText('В очереди').waitFor();
  console.log('PASS: scoped operator, native ALT device/inventory, package_check queued');
  pollAgent();
  await page.getByRole('button', { name: 'Обновить' }).click();
  await check.getByText('Выполнено').waitFor();
  const observed = await check.getByText(/Установлен · /).innerText();
  assert.match(observed, /alt/);
  console.log('PASS: native ALT agent applied package_check; UI report: ' + observed);
} finally {
  await browser?.close();
  vite.kill();
  spawnSync('podman', [...pod, 'stop', '--time', '1', name], { env: podEnv, stdio: 'ignore' });
  guest.kill();
}
