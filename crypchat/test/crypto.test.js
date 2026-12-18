import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateIdentity, deriveSessionKey, encryptMessage, decryptMessage, safetyNumber, fingerprint, nextCounter,
} from '../public/crypto.js';

async function pair() {
  const a = await generateIdentity(), b = await generateIdentity();
  const ka = await deriveSessionKey(a.privateJwk, a.publicKey, b.publicKey);
  const kb = await deriveSessionKey(b.privateJwk, b.publicKey, a.publicKey);
  return { a, b, ka, kb };
}

test('both sides derive the same key: A encrypts, B decrypts', async () => {
  const { ka, kb } = await pair();
  const p = await encryptMessage(ka, 'alice', 'bob', 1, 'hello bob 🔐');
  assert.equal(await decryptMessage(kb, 'alice', 'bob', p), 'hello bob 🔐');
});

test('ciphertext does not contain plaintext and IVs are unique', async () => {
  const { ka } = await pair();
  const p1 = await encryptMessage(ka, 'alice', 'bob', 1, 'secret');
  const p2 = await encryptMessage(ka, 'alice', 'bob', 2, 'secret');
  assert.notEqual(p1.iv, p2.iv);
  assert.notEqual(p1.ct, p2.ct);
  assert.ok(!Buffer.from(p1.ct, 'base64').toString().includes('secret'));
});

test('tampered ciphertext is rejected', async () => {
  const { ka, kb } = await pair();
  const p = await encryptMessage(ka, 'alice', 'bob', 1, 'pay 10');
  const bytes = Buffer.from(p.ct, 'base64'); bytes[0] ^= 1;
  await assert.rejects(decryptMessage(kb, 'alice', 'bob', { ...p, ct: bytes.toString('base64') }));
});

test('changing counter, sender or recipient breaks authentication (AAD)', async () => {
  const { ka, kb } = await pair();
  const p = await encryptMessage(ka, 'alice', 'bob', 5, 'hi');
  await assert.rejects(decryptMessage(kb, 'alice', 'bob', { ...p, n: 6 }));
  await assert.rejects(decryptMessage(kb, 'mallory', 'bob', p));
  await assert.rejects(decryptMessage(ka, 'bob', 'alice', p)); // reflection attack
});

test('an eavesdropper with a different key cannot decrypt', async () => {
  const { a, ka } = await pair();
  const eve = await generateIdentity();
  const ke = await deriveSessionKey(eve.privateJwk, eve.publicKey, a.publicKey);
  const p = await encryptMessage(ka, 'alice', 'bob', 1, 'private');
  await assert.rejects(decryptMessage(ke, 'alice', 'bob', p));
});

test('safety number is symmetric and fingerprints are stable', async () => {
  const a = await generateIdentity(), b = await generateIdentity();
  assert.equal(await safetyNumber(a.publicKey, b.publicKey), await safetyNumber(b.publicKey, a.publicKey));
  assert.equal(await fingerprint(a.publicKey), await fingerprint(a.publicKey));
});

test('counter is strictly increasing', () => {
  const far = Date.now() + 1e6;
  assert.equal(nextCounter(far), far + 1);
  assert.ok(nextCounter(0) > 0);
});
