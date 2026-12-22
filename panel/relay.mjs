const id = /^[A-Za-z0-9_-]{1,64}$/;
const packageName = /^[A-Za-z0-9][A-Za-z0-9@._+-]{0,127}$/;
const bearer = /^Bearer [0-9a-fA-F]{64}$/;
const origin = 'http://127.0.0.1:4174';
const maxBody = 16 * 1024;

export function relay(target) {
  return {
    name: 'stratum-loopback-read-only-relay',
    configureServer(server) {
      server.middlewares.use(async (req, res, next) => {
        if (!req.url?.startsWith('/v1/')) return next();
        const send = (code, message) => {
          res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end(JSON.stringify({ error: message }));
        };
        if (req.headers.host !== '127.0.0.1:4174' || (req.headers.origin && req.headers.origin !== origin)) {
          return send(403, 'access denied');
        }
        const url = new URL(req.url, origin);
        if (url.origin !== origin) return send(403, 'access denied');
        const read = req.method === 'GET' && (
          ['/v1/groups', '/v1/devices', '/v1/tasks'].includes(url.pathname)
          || /^\/v1\/devices\/[A-Za-z0-9_-]{1,64}$/.test(url.pathname)
        );
        const check = req.method === 'POST' && url.pathname === '/v1/tasks' && !url.search;
        if (!read && !check) return send(405, 'operation not supported by the panel');
        if (!bearer.test(req.headers.authorization ?? '')) return send(401, 'invalid bearer credential');
        const headers = { authorization: req.headers.authorization, accept: 'application/json' };
        let body;
        try {
          if (check) {
            if (!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type'] ?? '')) {
              return send(415, 'expected JSON');
            }
            const key = req.headers['idempotency-key'];
            if (typeof key !== 'string' || !id.test(key)) return send(400, 'invalid idempotency key');
            let count = 0;
            const chunks = [];
            for await (const chunk of req) {
              count += chunk.length;
              if (count > maxBody) return send(413, 'request body too large');
              chunks.push(chunk);
            }
            let value;
            try { value = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
            catch { return send(400, 'invalid JSON'); }
            if (!value || Object.keys(value).length !== 2 || typeof value.group !== 'string' ||
                !id.test(value.group) || !value.action || Object.keys(value.action).length !== 2 ||
                value.action.type !== 'package_check' || typeof value.action.package !== 'string' ||
                !packageName.test(value.action.package)) {
              return send(400, 'only a single package check is allowed');
            }
            body = JSON.stringify({ group: value.group, action: { type: 'package_check', package: value.action.package } });
            headers['content-type'] = 'application/json';
            headers['idempotency-key'] = key;
          }
          const upstream = await fetch(target + url.pathname + url.search, {
            method: req.method, headers, body, redirect: 'error', signal: AbortSignal.timeout(10_000),
          });
          // Deliberately copy neither Cookie nor Set-Cookie (nor arbitrary headers).
          const data = Buffer.from(await upstream.arrayBuffer());
          const resultHeaders = { 'Content-Type': upstream.headers.get('content-type') ?? 'application/json', 'Cache-Control': 'no-store' };
          const challenge = upstream.headers.get('www-authenticate');
          if (challenge) resultHeaders['WWW-Authenticate'] = challenge;
          res.writeHead(upstream.status, resultHeaders);
          res.end(data);
        } catch {
          if (!res.headersSent) send(502, 'local Stratum unavailable');
          else res.end();
        }
      });
    },
  };
}
