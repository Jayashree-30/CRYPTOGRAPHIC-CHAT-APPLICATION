import {
  generateIdentity, fingerprint, safetyNumber, deriveSessionKey,
  encryptMessage, decryptMessage, nextCounter,
} from './crypto.js';

const $ = (id) => document.getElementById(id);
const store = {
  get: (k, d) => { try { return JSON.parse(localStorage.getItem('crypchat.' + k)) ?? d; } catch { return d; } },
  set: (k, v) => localStorage.setItem('crypchat.' + k, JSON.stringify(v)),
};

let me = null;                 // { username, token, identity }
let roster = [];               // [{ username, publicKey, online }]
let current = null;            // peer username
const sessions = new Map();    // peer -> { pub, key }
const history = new Map();     // peer -> [{ dir, text, wire, bad }]
const unread = new Map();
const changed = new Set();     // peers whose key differs from the pinned (first-seen) key
let pins = {}, seen = {}, sent = {};

const hue = (s) => [...s].reduce((h, c) => (h * 31 + c.charCodeAt(0)) % 360, 7);
function avatar(name, online) {
  const a = document.createElement('div'); a.className = 'avatar'; a.textContent = name[0].toUpperCase();
  a.style.background = `linear-gradient(135deg,hsl(${hue(name)} 80% 62%),hsl(${(hue(name) + 55) % 360} 80% 45%))`;
  if (online !== undefined) { const d = document.createElement('i'); d.className = 'pip' + (online ? ' on' : ''); a.append(d); }
  return a;
}
const clock = (t) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

async function api(path, body) {
  const res = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'request failed');
  return data;
}

$('loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = $('username').value.trim().toLowerCase();
  try {
    const identity = store.get('identity:' + username) || (await generateIdentity());
    const { token } = await api('/api/register', { username, publicKey: identity.publicKey, token: store.get('token:' + username) });
    store.set('identity:' + username, identity);
    store.set('token:' + username, token);
    me = { username, token, identity };
    pins = store.get('pins:' + username, {});
    seen = store.get('seen:' + username, {});
    sent = store.get('sent:' + username, {});
    start();
  } catch (err) { $('loginErr').textContent = err.message; }
});

async function start() {
  $('login').hidden = true; $('app').hidden = false;
  $('me').textContent = me.username;
  $('meAvatar').replaceChildren(avatar(me.username, true));
  $('myFp').textContent = (await fingerprint(me.identity.publicKey)).slice(0, 19);
  const es = new EventSource('/api/events?token=' + me.token);
  es.addEventListener('users', (e) => { roster = JSON.parse(e.data); checkPins(); renderUsers(); if (current) renderChat(); });
  es.addEventListener('message', (e) => onMessage(JSON.parse(e.data)));
}

// Trust-on-first-use: pin each peer's key; warn loudly if it ever changes.
function checkPins() {
  for (const u of roster) {
    if (u.username === me.username) continue;
    if (!pins[u.username]) { pins[u.username] = u.publicKey; store.set('pins:' + me.username, pins); }
    else if (pins[u.username] !== u.publicKey) changed.add(u.username);
    else changed.delete(u.username);
  }
}

function renderUsers() {
  const ul = $('users'); ul.replaceChildren();
  const others = roster.filter((x) => x.username !== me.username);
  $('noUsers').hidden = others.length > 0;
  for (const u of others) {
    const li = document.createElement('li');
    if (u.username === current) li.className = 'active';
    const meta = document.createElement('div'); meta.className = 'meta';
    const nm = document.createElement('b'); nm.textContent = u.username + (changed.has(u.username) ? ' ⚠️' : '');
    const st = document.createElement('small'); st.textContent = u.online ? 'online' : 'offline';
    meta.append(nm, st); li.append(avatar(u.username, u.online), meta);
    if (unread.get(u.username)) { const b = document.createElement('span'); b.className = 'badge'; b.textContent = unread.get(u.username); li.append(b); }
    li.onclick = () => { current = u.username; unread.delete(u.username); renderUsers(); renderChat(); };
    ul.append(li);
  }
}

async function sessionFor(peer) {
  const entry = roster.find((u) => u.username === peer);
  if (!entry) throw new Error('unknown user');
  const cached = sessions.get(peer);
  if (cached && cached.pub === entry.publicKey) return cached.key;
  const key = await deriveSessionKey(me.identity.privateJwk, me.identity.publicKey, entry.publicKey);
  sessions.set(peer, { pub: entry.publicKey, key });
  return key;
}

async function renderChat() {
  const peer = roster.find((u) => u.username === current);
  if (!peer) return;
  $('empty').hidden = true; $('pane').hidden = false;
  $('peerAvatar').replaceChildren(avatar(peer.username, peer.online));
  $('peerName').textContent = peer.username;
  $('peerStatus').textContent = peer.online ? 'online' : 'offline · messages are delivered when they return';
  $('safety').textContent = await safetyNumber(me.identity.publicKey, peer.publicKey);
  const bad = changed.has(peer.username);
  const banner = $('banner'); banner.hidden = !bad; banner.replaceChildren();
  if (bad) {
    const t = document.createElement('span');
    t.textContent = `${peer.username}'s key changed since you first saw it. Verify their safety number before trusting.`;
    const b = document.createElement('button'); b.textContent = 'Trust new key';
    b.onclick = () => { pins[peer.username] = peer.publicKey; store.set('pins:' + me.username, pins); changed.delete(peer.username); renderUsers(); renderChat(); };
    banner.append(t, b);
  }
  $('text').disabled = $('composeForm').querySelector('button').disabled = bad;
  const box = $('messages'); box.replaceChildren();
  for (const m of history.get(current) || []) {
    const d = document.createElement('div'); d.className = 'msg ' + m.dir + (m.bad ? ' bad' : '');
    d.append(document.createTextNode(m.text));
    const tm = document.createElement('time'); tm.textContent = clock(m.t); d.append(tm);
    if (m.wire) {
      const det = document.createElement('details'), sum = document.createElement('summary'), pre = document.createElement('pre');
      sum.textContent = 'ciphertext on the wire'; pre.textContent = m.wire; det.append(sum, pre); d.append(det);
    }
    box.append(d);
  }
  box.scrollTop = box.scrollHeight;
}

const log = (peer, entry) => { if (!history.has(peer)) history.set(peer, []); history.get(peer).push({ t: Date.now(), ...entry}); };
const wireText = (p) => `n=${p.n}\niv=${p.iv}\nct=${p.ct}`;

$('composeForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = $('text').value.trim();
  if (!text || !current || changed.has(current)) return;
  $('text').value = '';
  try {
    const key = await sessionFor(current);
    const n = (sent[current] = nextCounter(sent[current] || 0));
    store.set('sent:' + me.username, sent);
    const payload = await encryptMessage(key, me.username, current, n, text);
    await api('/api/send', { token: me.token, to: current, payload });
    log(current, { dir: 'out', text, wire: wireText(payload) });
  } catch (err) { log(current, { dir: 'bad', text: 'Send failed: ' + err.message, bad: true }); }
  renderChat();
});

async function onMessage({ from, to, payload }) {
  if (!roster.some((u) => u.username === from)) roster = await (await fetch('/api/users')).json();
  try {
    if (!(payload.n > (seen[from] || 0))) throw new Error('replayed or out-of-order message rejected');
    if (changed.has(from)) throw new Error('sender key changed; message not decrypted');
    const key = await sessionFor(from);
    const text = await decryptMessage(key, from, to, payload);
    seen[from] = payload.n; store.set('seen:' + me.username, seen);
    log(from, { dir: 'in', text, wire: wireText(payload) });
  } catch (err) {
    log(from, { dir: 'bad', text: '⚠️ ' + (err.name === 'OperationError' ? 'Authentication failed: message was tampered with' : err.message), bad: true });
  }
  if (from === current) renderChat(); else { unread.set(from, (unread.get(from) || 0) + 1); renderUsers(); }
}

const modal = $('modal');
document.querySelectorAll('[data-info]').forEach((b) => b.addEventListener('click', () => { modal.hidden = false; }));
$('closeModal').addEventListener('click', () => { modal.hidden = true; });
modal.addEventListener('click', (e) => { if (e.target === modal) modal.hidden = true; });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') modal.hidden = true; });
