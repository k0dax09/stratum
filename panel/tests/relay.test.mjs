import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, request } from 'node:http';
import { once } from 'node:events';
import { relay } from '../relay.mjs';

async function localServer(handle) {
  const server = createServer(handle);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}
const address = (server) => 'http://127.0.0.1:' + server.address().port;
function wire(url, { method, headers, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = request(url, { method, headers }, (res) => {
      res.resume();
      res.on("end", () => resolve({ status: res.statusCode, headers: { get: (name) => res.headers[name] ?? null } }));
      res.on("error", reject);
    });
    req.on("error", reject);
    req.end(body);
  });
}

test('loopback relay authorizes narrow wire actions and strips cookies', async (t) => {
  const calls = [];
  const upstream = await localServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    calls.push([req.method, req.url, req.headers.cookie, Buffer.concat(chunks).toString()]);
    res.writeHead(req.method === 'POST' ? 201 : 200, { 'Content-Type': 'application/json', 'Set-Cookie': 'fixture=do-not-forward' });
    res.end('[]');
  });
  t.after(() => upstream.close());
  let middleware;
  relay(address(upstream)).configureServer({ middlewares: { use(handler) { middleware = handler; } } });
  const front = await localServer((req, res) => middleware(req, res, () => { res.writeHead(404); res.end(); }));
  t.after(() => front.close());
  const headers = { host: '127.0.0.1:4174', authorization: 'Bearer ' + 'a'.repeat(64) };
  let response = await wire(address(front) + '/v1/groups', { headers: { ...headers, cookie: 'fake=1' } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('set-cookie'), null);
  assert.deepEqual(calls[0], ['GET', '/v1/groups', undefined, '']);

  response = await wire(address(front) + '/v1/groups', { headers: { ...headers, origin: 'http://unrelated.invalid' } });
  assert.equal(response.status, 403);
  response = await wire(address(front) + '/v1/events?group=a', { headers });
  assert.equal(response.status, 405);
  response = await wire(address(front) + '/v1/groups', { headers: { host: '127.0.0.1:4174' } });
  assert.equal(response.status, 401);

  const submit = (action) => wire(address(front) + '/v1/tasks', {
    method: 'POST', headers: { ...headers, 'Content-Type': 'application/json', 'Idempotency-Key': 'fixture-1' },
    body: JSON.stringify({ group: 'classroom', action }),
  });
  response = await submit({ type: 'package_list_install', packages: ['bash'] });
  assert.equal(response.status, 400);
  assert.equal(calls.length, 1);
  response = await submit({ type: 'package_check', package: 'bash' });
  assert.equal(response.status, 201);
  assert.deepEqual(JSON.parse(calls[1][3]), { group: 'classroom', action: { type: 'package_check', package: 'bash' } });
});
