// Crypto core shared by the browser client and the tests (Web Crypto API only).
// Scheme: ECDH P-256 -> HKDF-SHA256 -> AES-256-GCM, with sender|recipient|counter as AAD.
const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };

export const toB64 = (buf) => {
  let s = '';
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s);
};
export const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const sha256 = async (data) => new Uint8Array(await subtle.digest('SHA-256', data));
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');

/** Long-term identity keypair. privateJwk stays on the device; publicKey is shared. */
export async function generateIdentity() {
  const kp = await subtle.generateKey(ECDH, true, ['deriveBits']);
  return {
    privateJwk: await subtle.exportKey('jwk', kp.privateKey),
    publicKey: toB64(await subtle.exportKey('raw', kp.publicKey)),
  };
}

/** Human-readable fingerprint of a public key. */
export async function fingerprint(publicKey) {
  return hex(await sha256(fromB64(publicKey))).slice(0, 32).match(/.{4}/g).join(' ');
}

/** Same on both sides; users compare it out-of-band to detect a man-in-the-middle. */
export async function safetyNumber(pubA, pubB) {
  const [x, y] = [pubA, pubB].sort();
  const h = await sha256(enc.encode(`${x}|${y}`));
  const groups = [];
  for (let i = 0; i < 12; i += 2) groups.push(String(((h[i] << 8) | h[i + 1]) % 100000).padStart(5, '0'));
  return groups.join(' ');
}

/** Derive the shared AES-GCM key for a conversation (identical on both sides). */
export async function deriveSessionKey(privateJwk, myPub, peerPub) {
  const priv = await subtle.importKey('jwk', privateJwk, ECDH, false, ['deriveBits']);
  const pub = await subtle.importKey('raw', fromB64(peerPub), ECDH, false, []);
  const secret = await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256);
  const hkdfKey = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  const [x, y] = [myPub, peerPub].sort();
  const salt = await sha256(enc.encode(`${x}|${y}`));
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('crypchat-v2') },
    hkdfKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

const aad = (from, to, n) => enc.encode(`${from}|${to}|${n}`);

export async function encryptMessage(key, from, to, n, text) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(from, to, n) }, key, enc.encode(text));
  return { n, iv: toB64(iv), ct: toB64(ct) };
}

/** Throws if the ciphertext, IV, counter, sender or recipient were altered. */
export async function decryptMessage(key, from, to, payload) {
  const pt = await subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(payload.iv), additionalData: aad(from, to, payload.n) },
    key, fromB64(payload.ct),
  );
  return dec.decode(pt);
}

/** Strictly increasing counter (survives reloads); receivers reject n <= last seen. */
export const nextCounter = (last) => Math.max(Date.now(), last + 1);
