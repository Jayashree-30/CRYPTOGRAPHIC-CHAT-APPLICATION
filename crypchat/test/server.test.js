import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../server.js';
import { generateIdentity } from '../public/crypto.js';

let server, base;
test.before(async () => {
  server = createApp();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => { server.closeAllConnections(); server.close(); });

const post = (p, body) => fetch(base + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
async function readUntil(res, needle) {
  const reader = res.body.getReader(), dec = new TextDecoder();
  let buf = '';
  while (!buf.includes(needle)) { const { value, done } = await reader.read(); if (done) break; buf += dec.decode(value); }
  await reader.cancel();
  return buf;
}
let alice, bob;

test('register issues a token; duplicate username is rejected', async () => {
  const a = await generateIdentity(), b = await generateIdentity();
  const r1 = await post('/api/register', { username: 'alice', publicKey: a.publicKey });
  assert.equal(r1.status, 200);
  alice = { ...a, token: (await r1.json()).token };
  const r2 = await post('/api/register', { username: 'bob', publicKey: b.publicKey });
  bob = { ...b, token: (await r2.json()).token };
  assert.equal((await post('/api/register', { username: 'alice', publicKey: b.publicKey })).status, 409);
  assert.equal((await post('/api/register', { username: 'x', publicKey: b.publicKey })).status, 400);
});

test('sending requires a valid token', async () => {
  const r = await post('/api/send', { token: 'nope', to: 'bob', payload: { n: 1, iv: 'a', ct: 'b' } });
  assert.equal(r.status, 401);
});

test('offline message is queued and delivered byte-for-byte on connect', async () => {
  const payload = { n: 42, iv: 'AAAAAAAAAAAAAAAA', ct: 'c2VhbGVkLWJ5dGVz' };
  const s = await post('/api/send', { token: alice.token, to: 'bob', payload });
  assert.equal(s.status, 202);
  assert.equal((await s.json()).delivered, false);
  const res = await fetch(`${base}/api/events?token=${bob.token}`);
  const text = await readUntil(res, 'event: message');
  assert.match(text, /event: users/);
  assert.ok(text.includes(JSON.stringify(payload)), 'server must relay ciphertext unchanged');
  assert.ok(text.includes('"from":"alice"'), 'sender comes from the token, not the request body');
});

test('static files are served and path traversal is blocked', async () => {
  assert.equal((await fetch(base + '/')).status, 200);
  assert.notEqual((await fetch(base + '/%2e%2e/server.js')).status, 200);
});
