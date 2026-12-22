import { createServer } from 'node:http';

const testToken = 'a'.repeat(64);
const viewerToken = 'b'.repeat(64);
const now = Math.floor(Date.now() / 1000);
const inventories = {
  'pc-01': { distribution: 'altlinux', version: '11', architecture: 'x86_64', cpu_model: 'QEMU TCG CPU', logical_cpus: 2, ram_bytes: 2 * 1024 ** 3, root_available_bytes: 64 * 1024 ** 3, root_total_bytes: 120 * 1024 ** 3 },
};
const devices = {
  classroom: [{ id: 'pc-01', last_seen_at: now }, { id: 'pc-02', last_seen_at: null }],
  workshop: [{ id: 'pc-11', last_seen_at: now - 200 }],
};
const tasks = {
  classroom: [
    { id: 3, batch_id: 3, device: 'pc-01', action: { type: 'package_check', package: 'printer-driver' }, status: 'failed', attempt: 1, lease_until: null, detail: 'Ошибка чтения базы пакетов' },
    { id: 2, batch_id: 2, device: 'pc-02', action: { type: 'inventory' }, status: 'queued', attempt: 0, lease_until: null, detail: null },
    { id: 1, batch_id: 1, device: 'pc-01', action: { type: 'package_check', package: 'bash' }, status: 'applied', attempt: 1, lease_until: null, detail: '{"package":"bash","installed":true,"version":"5.2.15-alt1"}' },
  ],
  workshop: [],
};
const batches = new Map();
let nextID = 4;
const server = createServer(async (req, res) => {
  function send(status, body) {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Set-Cookie': 'fixture=must-not-be-forwarded; Path=/; HttpOnly' });
    res.end(JSON.stringify(body));
  }
  const authorization = req.headers.authorization;
  const viewer = authorization === 'Bearer ' + viewerToken;
  if (!viewer && authorization !== 'Bearer ' + testToken) return send(401, { error: 'invalid bearer credential' });
  if (req.headers.cookie) return send(400, { error: 'unexpected cookie' });
  const url = new URL(req.url, 'http://127.0.0.1');
  const group = url.searchParams.get('group');
  if (req.method === 'GET' && url.pathname === '/v1/groups') return send(200, viewer ? ['classroom'] : Object.keys(devices));
  if (req.method === 'GET' && !Object.hasOwn(devices, group ?? '')) return send(404, { error: 'record not found' });
  if (viewer && group && group !== 'classroom') return send(403, { error: 'access denied' });
  if (req.method === 'GET' && url.pathname === '/v1/devices') return send(200, devices[group]);
  if (req.method === 'GET' && url.pathname.startsWith('/v1/devices/')) {
    const device = devices[group].find((d) => d.id === url.pathname.split('/').at(-1));
    return device ? send(200, { ...device, group, last_known_os: null, last_inventory: inventories[device.id] ?? null }) : send(404, { error: 'record not found' });
  }
  if (req.method === 'GET' && url.pathname === '/v1/tasks') return send(200, tasks[group].slice(0, 5));
  if (req.method === 'POST' && url.pathname === '/v1/tasks') {
    if (viewer) return send(403, { error: 'access denied' });
    const key = req.headers['idempotency-key'];
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    let value;
    try { value = JSON.parse(Buffer.concat(chunks).toString()); }
    catch { return send(400, { error: 'invalid JSON' }); }
    if (!Object.hasOwn(devices, value.group)) return send(404, { error: 'record not found' });
    if (value.action?.type !== 'package_check') return send(405, { error: 'not supported by fixture' });
    if (batches.has(key)) return send(200, batches.get(key));
    const batchId = nextID;
    const created = devices[value.group].map(({ id }) => ({ id: nextID++, batch_id: batchId, device: id, action: value.action, status: 'queued', attempt: 0, lease_until: null, detail: null }));
    tasks[value.group].unshift(...created);
    const batch = { batch_id: batchId, task_ids: created.map((t) => t.id) };
    batches.set(key, batch);
    return send(201, batch);
  }
  return send(404, { error: 'not found' });
});

server.listen(Number(process.env.STRATUM_FIXTURE_PORT || '4192'), '127.0.0.1');
