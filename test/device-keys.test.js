// spec/unsea.md §7.4–§7.8: device keys. Node has no IndexedDB, so these use a store that keeps values the
// way IndexedDB does (structured clone, CryptoKey included). test/device-keys.html checks the same in a
// browser, with the real IndexedDB.
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  generateRandomPair,
  saveDeviceKeys,
  loadDeviceKeys,
  loadKeys,
  clearKeys,
  encryptMessageWithMeta,
  decryptMessageWithMeta,
} from '../dist/unsea.mjs';

/** A store like IndexedDB: values go in and come out as structured clones. */
function cloneStore() {
  const map = new Map();
  return {
    map,
    async get(k) { return map.has(k) ? structuredClone(map.get(k)) : undefined; },
    async set(k, v) { map.set(k, structuredClone(v)); },
    async del(k) { map.delete(k); },
  };
}

test('§7.4 a pair saved as device keys loads again, and still opens what was sealed to it', async () => {
  const store = cloneStore();
  const pair = await generateRandomPair();
  await saveDeviceKeys('me', pair, { store });
  const loaded = await loadDeviceKeys('me', { store });
  assert.deepEqual(loaded, pair);
  const sealed = await encryptMessageWithMeta('hello', { pub: pair.pub, epub: pair.epub, kpub: pair.kpub });
  assert.equal(await decryptMessageWithMeta(sealed, loaded), 'hello');
});

test('§7.4 the device key is a non-extractable AES-256-GCM CryptoKey, and cannot be exported', async () => {
  const store = cloneStore();
  await saveDeviceKeys('me', await generateRandomPair(), { store });
  const { key } = store.map.get('me');
  assert.ok(key instanceof CryptoKey);
  assert.equal(key.extractable, false);
  assert.equal(key.algorithm.name, 'AES-GCM');
  assert.equal(key.algorithm.length, 256);
  assert.deepEqual([...key.usages].sort(), ['decrypt', 'encrypt']);
  await assert.rejects(crypto.subtle.exportKey('raw', key));
});

test('§7.5 the record: v 1, kind device, a 12-byte iv new for every save, and no private key in it', async () => {
  const store = cloneStore();
  const pair = await generateRandomPair();
  await saveDeviceKeys('me', pair, { store });
  const first = store.map.get('me');
  assert.deepEqual(Object.keys(first).sort(), ['ct', 'iv', 'key', 'kind', 'v']);
  assert.equal(first.v, 1);
  assert.equal(first.kind, 'device');
  assert.equal(Buffer.from(first.iv, 'base64url').length, 12);
  const text = JSON.stringify({ iv: first.iv, ct: first.ct });
  for (const field of ['priv', 'epriv', 'qpriv', 'kpriv']) assert.ok(!text.includes(pair[field]), `${field} is not in the record`);
  await saveDeviceKeys('me', pair, { store });
  assert.notEqual(store.map.get('me').iv, first.iv);
});

test('§7.5 the name is bound to the record: one copied under another name does not open', async () => {
  const store = cloneStore();
  await saveDeviceKeys('alice', await generateRandomPair(), { store });
  store.map.set('mallory', store.map.get('alice'));
  await assert.rejects(loadDeviceKeys('mallory', { store }), /do not open/);
});

test('§7.6 without the platform\'s own WebCrypto, saving and loading refuse (no fallback)', async () => {
  const store = cloneStore();
  const pair = await generateRandomPair();
  await saveDeviceKeys('me', pair, { store });
  const real = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: { getRandomValues: (a) => real.value.getRandomValues(a) } });
  try {
    await assert.rejects(saveDeviceKeys('other', pair, { store }), /own WebCrypto/);
    await assert.rejects(loadDeviceKeys('me', { store }), /own WebCrypto/);
    assert.ok(!store.map.has('other'), 'nothing was stored');
  } finally {
    Object.defineProperty(globalThis, 'crypto', real);
  }
});

test('§7.7 a pair without its post-quantum private keys is refused', async () => {
  const store = cloneStore();
  const pair = await generateRandomPair();
  for (const missing of ['priv', 'qpriv', 'kpriv']) {
    const { [missing]: _, ...partial } = pair;
    await assert.rejects(saveDeviceKeys('me', partial, { store }), /post-quantum private keys/, `without ${missing}`);
  }
  const classic = await generateRandomPair({ postQuantum: false });
  await assert.rejects(saveDeviceKeys('me', classic, { store }), /post-quantum private keys/);
  assert.equal(store.map.size, 0);
});

test('§7.8 loading refuses another version or kind, an unusable key, and a changed ciphertext', async () => {
  const store = cloneStore();
  await saveDeviceKeys('me', await generateRandomPair(), { store });
  const good = store.map.get('me');
  const tryWith = async (changes, why) => {
    store.map.set('x', { ...good, ...changes });
    await assert.rejects(loadDeviceKeys('x', { store }), why);
  };
  await tryWith({ v: 2 }, /does not hold device keys/);
  await tryWith({ kind: 'password' }, /does not hold device keys/);
  const extractable = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  await tryWith({ key: extractable }, /unusable device key/);
  const short = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt', 'decrypt']);
  await tryWith({ key: short }, /unusable device key/);
  await tryWith({ key: 'raw bytes' }, /unusable device key/);
  const other = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  await tryWith({ key: other }, /do not open/);
  const ct = Buffer.from(good.ct, 'base64url'); ct[0] ^= 1;
  await tryWith({ ct: ct.toString('base64url') }, /do not open/);
  await tryWith({ iv: Buffer.alloc(8).toString('base64url') }, /do not open/);
  assert.equal(await loadDeviceKeys('nothing-here', { store }), undefined);
});

test('§7.8 loadKeys refuses a device record instead of reading it as unencrypted', async () => {
  const store = cloneStore();
  await saveDeviceKeys('me', await generateRandomPair(), { store });
  await assert.rejects(loadKeys('me', null, { store, allowUnencrypted: true }), /holds device keys/);
  await assert.rejects(loadKeys('me', 'a password', { store }), /holds device keys/);
  await clearKeys('me', { store });
  assert.equal(await loadDeviceKeys('me', { store }), undefined);
});
