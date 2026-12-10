// spec/unsea.md, chapter 9: the test vectors. Each must keep passing in every later version.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as u from '../dist/unsea.mjs';

const v = JSON.parse(readFileSync(new URL('../spec/vectors.json', import.meta.url), 'utf8'));
const alice = v.derivePair.pair;

test('§1.2 SHA-256 of text: UTF-8 bytes, no normalization or trimming', async () => {
  for (const c of v.sha256) {
    assert.equal(await u.sha256(c.input), c.hex);
    if (c.base64url) assert.equal(await u.sha256(c.input, 'base64url'), c.base64url);
  }
});

test('§2.3 derivePair: the same password and salt give the same keys, post-quantum ones included', async () => {
  const pair = await u.derivePair(v.derivePair.password, v.derivePair.salt);
  assert.deepEqual(pair, alice);
  assert.ok(u.hasPostQuantumKeys(pair), '§2.1 a new key pair MUST carry post-quantum keys');
});

test('§2.4 derivePair with legacyUnsalted reproduces 1.x keys (no post-quantum keys)', async () => {
  assert.deepEqual(await u.derivePair(v.derivePairLegacy.password, { legacyUnsalted: true }), v.derivePairLegacy.pair);
});

test('§3.2 an ECDSA P-256 signature is deterministic (RFC 6979, low S, 64-byte compact)', async () => {
  assert.equal(await u.signMessage(v.ecdsa.message, v.ecdsa.priv), v.ecdsa.signature);
  assert.equal(await u.verifyMessage(v.ecdsa.message, v.ecdsa.signature, v.ecdsa.pub), true);
  assert.equal(await u.verifyMessage(`${v.ecdsa.message} `, v.ecdsa.signature, v.ecdsa.pub), false, '§3.1 every byte is signed');
});

test('§3.3 a hybrid signature verifies with { pub, qpub }, and only as a hybrid', async () => {
  const keys = { pub: v.hybrid.pub, qpub: v.hybrid.qpub };
  assert.equal(await u.verifyMessage(v.hybrid.message, v.hybrid.signature, keys), true);
  // §3.4 a verifier that has the qpub accepts no plain ECDSA signature
  assert.equal(await u.verifyMessage(v.ecdsa.message, v.ecdsa.signature, keys), false);
  // either half alone fails: the ECDSA half is not a plain signature on the message
  const [classic] = v.hybrid.signature.slice(4).split('.');
  assert.equal(await u.verifyMessage(v.hybrid.message, classic, v.hybrid.pub), false);
});

test('§4.2–4.4 sealed messages of every version open with the recipient keys', async () => {
  assert.equal(await u.decryptMessageWithMeta(v.seal.v3, alice), v.seal.plaintext);
  assert.equal(await u.decryptMessageWithMeta(v.seal.v2, alice), v.seal.plaintext);
  assert.equal(await u.decryptMessageWithMeta(v.seal.v1, alice.epriv), v.seal.plaintext);
  // §4.3 v3 needs the post-quantum key: epriv alone can't open it
  await assert.rejects(u.decryptMessageWithMeta(v.seal.v3, alice.epriv));
  // §4.2 the metadata is authenticated: a changed timestamp fails
  await assert.rejects(u.decryptMessageWithMeta({ ...v.seal.v2, timestamp: v.seal.v2.timestamp + 1 }, alice));
});

test('§4.5 sender-to-receiver messages open with the receiver keys and the sender epub, in one direction only', async () => {
  const bob = v.pair.bob;
  assert.equal(await u.decryptBySenderForReceiver(v.pair.v3, alice.epub, bob), v.pair.plaintext);
  assert.equal(await u.decryptBySenderForReceiver(v.pair.v2, alice.epub, bob), v.pair.plaintext);
  // bounced back to the sender, as if bob wrote it: fails (direction-bound)
  await assert.rejects(u.decryptBySenderForReceiver(v.pair.v2, bob.epub, alice));
});

test('§5 password records of every version open with the password, and not without', async () => {
  for (const r of [v.password.v3, v.password.v2]) {
    assert.deepEqual(await u.decryptWithPassword(r, v.password.password), v.password.value);
    await assert.rejects(u.decryptWithPassword(r, `${v.password.password}!`));
  }
  // §5.2 Argon2id parameters below the minimum are refused before any work
  await assert.rejects(u.decryptWithPassword({ ...v.password.v3, m: 1024 }, v.password.password), /out of range/);
});

test('§6 proof of work: the first nonce that meets the difficulty; verifiers set the minimum', async () => {
  const w = await u.generateWork(v.work.data, v.work.difficulty);
  assert.equal(w.nonce, v.work.nonce);
  assert.equal(w.hash, v.work.hash);
  assert.equal(w.hashHex, v.work.hashHex);
  assert.equal((await u.verifyWork(w, { minDifficulty: 2 })).valid, true);
  assert.equal((await u.verifyWork(w, { minDifficulty: 3 })).valid, false);
});

test('§6.3 a signed proof: the signature covers every field of the proof', async () => {
  const s = v.signedWork;
  assert.equal((await u.verifySignedWork(s, s.pub, { minDifficulty: 2 })).valid, true);
  assert.equal((await u.verifySignedWork({ ...s, timestamp: s.timestamp + 1, signedPayload: undefined }, s.pub, { minDifficulty: 2 })).valid, false);
});

test('§7 key export to JWK and PEM is byte-exact and imports back', async () => {
  assert.deepEqual(await u.exportToJWK(v.export.priv), v.export.jwk);
  assert.equal(await u.exportToPEM(v.export.priv), v.export.pem);
  assert.equal(await u.importFromPEM(v.export.pem), v.export.priv);
  assert.equal(await u.importFromJWK(v.export.jwk), v.export.priv);
});
