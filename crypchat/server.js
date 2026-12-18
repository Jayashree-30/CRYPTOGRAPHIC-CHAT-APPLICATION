// crypchat relay server. Zero dependencies (Node >= 20).
// It authenticates users with a bearer token, relays sealed messages over
// Server-Sent Events, and NEVER sees plaintext or private keys.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';
import path from 'node:path';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};
const NAME_RE = /^[a-z0-9_]{3,20}$/;
const MAX_QUEUE = 100;

const sameToken = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

export function createApp() {
  /** username -> { publicKey, token, streams:Set<res>, queue:[] } */
  const users = new Map();
  /** token -> username */
  const byToken = new Map();

  const json = (res, code, obj) => {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(obj));
  };
  const readBody = (req) =>
    new Promise((resolve, reject) => {
      let data = '';
      req.on('data', (c) => {
        data += c;
        if (data.length > 32768) { reject(new Error('body too large')); req.destroy(); }
      });
      req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch (e) { reject(e); } });
      req.on('error', reject);
    });
  const sse = (res, event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
  const roster = () =>
    [...users].map(([username, u]) => ({ username, publicKey: u.publicKey, online: u.streams.size > 0 }));
  const broadcastRoster = () => {
    const r = roster();
    for (const u of users.values()) for (const s of u.streams) sse(s, 'users', r);
  };

  async function handleApi(req, res, url) {
    if (req.method === 'GET' && url.pathname === '/api/users') return json(res, 200, roster());

    if (req.method === 'POST' && url.pathname === '/api/register') {
      const { username, publicKey, token } = await readBody(req);
      if (!NAME_RE.test(username || '')) return json(res, 400, { error: 'username must be 3-20 chars: a-z, 0-9, _' });
      if (typeof publicKey !== 'string' || publicKey.length < 80 || publicKey.length > 200)
        return json(res, 400, { error: 'invalid public key' });
      const existing = users.get(username);
      if (existing && !sameToken(existing.token, token || ''))
        return json(res, 409, { error: 'username already taken' });
      const user = existing || { token: randomBytes(24).toString('hex'), streams: new Set(), queue: [] };
      user.publicKey = publicKey;
      users.set(username, user);
      byToken.set(user.token, username);
      broadcastRoster();
      return json(res, 200, { token: user.token });
    }

    if (req.method === 'POST' && url.pathname === '/api/send') {
      const { token, to, payload } = await readBody(req);
      const from = byToken.get(token);
      if (!from) return json(res, 401, { error: 'unauthorized' });
      const target = users.get(to);
      if (!target) return json(res, 404, { error: 'unknown recipient' });
      const ok = payload && Number.isFinite(payload.n) && typeof payload.iv === 'string' &&
        typeof payload.ct === 'string' && payload.iv.length <= 32 && payload.ct.length <= 16000;
      if (!ok) return json(res, 400, { error: 'invalid payload' });
      const msg = { from, to, payload: { n: payload.n, iv: payload.iv, ct: payload.ct }, ts: Date.now() };
      if (target.streams.size) {
        for (const s of target.streams) sse(s, 'message', msg);
      } else {
        target.queue.push(msg);
        if (target.queue.length > MAX_QUEUE) target.queue.shift();
      }
      return json(res, 202, { delivered: target.streams.size > 0 });
    }

    if (req.method === 'GET' && url.pathname === '/api/events') {
      const username = byToken.get(url.searchParams.get('token'));
      if (!username) return json(res, 401, { error: 'unauthorized' });
      const user = users.get(username);
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
      user.streams.add(res);
      sse(res, 'users', roster());
      for (const m of user.queue.splice(0)) sse(res, 'message', m);
      const beat = setInterval(() => res.write(': ping\n\n'), 25000);
      req.on('close', () => { clearInterval(beat); user.streams.delete(res); broadcastRoster(); });
      broadcastRoster();
      return;
    }
    json(res, 404, { error: 'not found' });
  }

  async function handleStatic(req, res, url) {
    let rel;
    try { rel = decodeURIComponent(url.pathname); } catch { res.writeHead(400); return res.end(); }
    const file = path.normalize(path.join(PUBLIC_DIR, rel === '/' ? 'index.html' : rel));
    if (!file.startsWith(PUBLIC_DIR + path.sep)) { res.writeHead(403); return res.end('Forbidden'); }
    try {
      const body = await readFile(file);
      res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
      res.end(body);
    } catch { res.writeHead(404); res.end('Not found'); }
  }

  return http.createServer(async (req, res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'self'; connect-src 'self'; frame-ancestors 'none'");
    res.setHeader('Referrer-Policy', 'no-referrer');
    const url = new URL(req.url, 'http://localhost');
    try {
      if (url.pathname.startsWith('/api/')) await handleApi(req, res, url);
      else await handleStatic(req, res, url);
    } catch (e) {
      if (!res.headersSent) json(res, 400, { error: 'bad request' });
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT) || 3000;
  createApp().listen(port, () => console.log(`crypchat running at http://localhost:${port}`));
}
