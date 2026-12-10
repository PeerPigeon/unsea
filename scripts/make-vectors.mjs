// Makes spec/vectors.json: the test vectors of spec/unsea.md, from this build (dist/unsea.mjs).
// Run once per format change: `npm run build && node scripts/make-vectors.mjs`. Vectors already in the
// file are kept (they must keep passing for ever); only missing ones are added.
//
// Deterministic results (hashes, key derivation, P-256 signatures, proof of work, key export) are
// checked byte for byte. Randomized ones (sealing, hybrid signatures, password records) are made once
// here and checked as fixed inputs that must open, decrypt or verify.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { p256 } from '@noble/curves/p256';
import * as u from '../dist/unsea.mjs';

const OUT = new URL('../spec/vectors.json', import.meta.url);
const old = existsSync(OUT) ? JSON.parse(readFileSync(OUT, 'utf8')) : {};
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const fromB64u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const jwkToKey = (jwk) => { const [x, y] = jwk.split('.'); return new Uint8Array([4, ...fromB64u(x), ...fromB64u(y)]); };

const v = {};
v.note = 'spec/unsea.md, chapter 9. Made by scripts/make-vectors.mjs; checked by test/vectors.test.js. Never change or remove a vector: add new ones.';

// 1. Encodings and hashes
v.sha256 = [
  { input: '', hex: await u.sha256(''), base64url: await u.sha256('', 'base64url') },
  { input: 'unsea', hex: await u.sha256('unsea'), base64url: await u.sha256('unsea', 'base64url') },
  { input: ' pay bob 100\n', hex: await u.sha256(' pay bob 100\n') },
];

// 2. Key pairs from a password (PBKDF2-SHA256, 600,000 iterations; post-quantum seeds too)
const password = 'correct horse battery staple';
const salt = 'alice';
const derived = old.derivePair?.pair ?? await u.derivePair(password, salt);
v.derivePair = { password, salt, pair: derived };
// 1.x keys (no salt), reproduced for migration
v.derivePairLegacy = { password, pair: old.derivePairLegacy?.pair ?? await u.derivePair(password, { legacyUnsalted: true }) };

// 3. Signatures
const msg = 'unsea/vector message';
v.ecdsa = { message: msg, priv: derived.priv, pub: derived.pub, signature: await u.signMessage(msg, derived.priv) };
v.hybrid = old.hybrid ?? { message: msg, pub: derived.pub, qpub: derived.qpub, signature: await u.signMessage(msg, derived) };

// 4. Sealing (decrypt vectors: each must open with the recipient's keys)
const recipient = derived;
v.seal = old.seal ?? {
  recipient: 'derivePair.pair',
  plaintext: 'sealed to alice',
  v2: await u.encryptMessageWithMeta('sealed to alice', { epub: recipient.epub }),
  v3: await u.encryptMessageWithMeta('sealed to alice', { epub: recipient.epub, kpub: recipient.kpub }),
  v1: await (async () => {
    // unsea 1.x: AES-GCM key = SHA-256(ECDH x), no additional data, no version field
    const eph = p256.utils.randomPrivateKey();
    const shared = p256.getSharedSecret(eph, jwkToKey(recipient.epub)).slice(1);
    const key = await subtle.importKey('raw', await subtle.digest('SHA-256', shared), { name: 'AES-GCM' }, false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode('sealed to alice'));
    const pub = p256.getPublicKey(eph, false);
    return { ciphertext: b64u(ct), iv: b64u(iv), sender: `${b64u(pub.slice(1, 33))}.${b64u(pub.slice(33))}`, timestamp: 1700000000000 };
  })(),
};
const bob = old.pair?.bob ?? await u.generateRandomPair();
v.pair = old.pair ?? {
  sender: 'derivePair.pair',
  bob,
  plaintext: 'from alice to bob',
  v2: await u.encryptBySenderForReceiver('from alice to bob', derived.epriv, bob.epub),
  v3: await u.encryptBySenderForReceiver('from alice to bob', derived.epriv, { epub: bob.epub, kpub: bob.kpub }),
};

// 5. Passwords
v.password = old.password ?? {
  password: 'open sesame',
  value: { hello: 'world', n: 1 },
  v3: await u.encryptWithPassword({ hello: 'world', n: 1 }, 'open sesame'),
  v2: await (async () => {
    // PBKDF2-SHA256 with its iteration count stored
    const s = crypto.getRandomValues(new Uint8Array(16)); const iv = crypto.getRandomValues(new Uint8Array(12));
    const km = await subtle.importKey('raw', enc.encode('open sesame'), { name: 'PBKDF2' }, false, ['deriveKey']);
    const key = await subtle.deriveKey({ name: 'PBKDF2', salt: s, iterations: 600000, hash: 'SHA-256' }, km, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const data = await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify({ hello: 'world', n: 1 })));
    return { encrypted: true, iterations: 600000, salt: b64u(s), iv: b64u(iv), data: b64u(data) };
  })(),
};

// 6. Proof of work
const work = await u.generateWork('unsea/vector work', 2);
v.work = { data: 'unsea/vector work', difficulty: 2, nonce: work.nonce, hash: work.hash, hashHex: work.hashHex };
const fixedWork = { data: 'unsea/vector work', nonce: work.nonce, hash: work.hash, hashHex: work.hashHex, difficulty: 2, timestamp: 1700000000000 };
const workPayload = `unsea/v2/work|${JSON.stringify([fixedWork.data, fixedWork.nonce, fixedWork.hash, fixedWork.difficulty, fixedWork.timestamp])}`;
v.signedWork = { ...fixedWork, signedPayload: workPayload, signature: await u.signMessage(workPayload, derived.priv), pub: derived.pub };

// 7. Key export
v.export = { priv: derived.priv, jwk: await u.exportToJWK(derived.priv), pem: await u.exportToPEM(derived.priv) };

writeFileSync(OUT, JSON.stringify(v, null, 2) + '\n');
console.log('wrote', OUT.pathname);
