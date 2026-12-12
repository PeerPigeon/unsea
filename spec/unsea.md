# UnSea specification

**Revision:** 2 (describes unsea 3.2.x)
**Status:** normative for UnSea and for every implementation that must read or write its formats
**Vectors:** [`vectors.json`](vectors.json), checked by `test/vectors.test.js`

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are as in RFC 2119. Text marked *Note* is
not normative.

## Changelog

- **Revision 2:** device keys (§7.4–§7.9): a key pair kept on a device with no password, sealed by a
  WebCrypto AES key the page cannot read out. Nothing earlier changes; data made with revision 1 opens
  as before.
- **Revision 1:** first written; describes the formats unsea 3.1.x writes and reads. Post-quantum keys
  are a requirement for everything new (§0).

---

## 0. Post-quantum is required

0.1 Every key pair made for new use MUST carry post-quantum keys: ML-DSA-65 for signing and ML-KEM-768
for sealing (§2.1).

0.2 A signer whose key pair has post-quantum keys MUST sign with the hybrid signature (§3.3).
A verifier that knows the signer's `qpub` MUST accept only hybrid signatures from it (§3.4).

0.3 A message sealed to a recipient whose public keys include `kpub` MUST use the hybrid format,
version 3 (§4.3, §4.5).

0.4 The classic-only formats (P-256 alone: plain ECDSA signatures, sealing versions 1 and 2, key pairs
without post-quantum keys) MUST still be read, so existing data stays usable, and MUST NOT be written
for new data. An existing classic-only key pair SHOULD be upgraded (`upgradePair`) the next time its
owner unlocks it; its identity (`pub`) does not change.

*Note (known gaps, to close):* the 3.1 API can still produce classic-only output: `generateRandomPair({ postQuantum: false })`,
`signMessage(msg, privString)` (a bare private key) and sealing to `{ epub }` without the recipient's
`kpub`. Those calls are kept for reading and migrating old data. Code that writes new data MUST NOT use
them. A later revision removes or restricts them.

## 1. Encodings

1.1 Binary values are written as **base64url without padding** (RFC 4648 §5). A reader MUST refuse
characters outside `A–Z a–z 0–9 - _`.

1.2 Text is encoded as **UTF-8, exactly as given**: no Unicode normalization and no trimming, for
signing, sealing and hashing. (Unsea 1.x normalized and trimmed. That made `" pay bob 100\n"` and
`"pay bob 100"` the same message; it MUST NOT.)

1.3 `sha256(input, output)` hashes text (§1.2) or bytes; output is lowercase hex, base64url or raw
bytes. *Vectors:* `sha256`.

## 2. Key pairs

2.1 A key pair is a JSON object of base64url strings:

| Field | What | Size |
| --- | --- | --- |
| `pub` | P-256 signing public key, written `x.y` (each coordinate base64url, 32 bytes) | 2 × 32 bytes |
| `priv` | P-256 signing private key (a valid scalar) | 32 bytes |
| `epub` | P-256 key-agreement public key, `x.y` | 2 × 32 bytes |
| `epriv` | P-256 key-agreement private key | 32 bytes |
| `qpub` | ML-DSA-65 (FIPS 204) public key | 1952 bytes |
| `qpriv` | ML-DSA-65 **seed** (the secret key is regenerated from it) | 32 bytes |
| `kpub` | ML-KEM-768 (FIPS 203) encapsulation key | 1184 bytes |
| `kpriv` | ML-KEM-768 **seed** | 64 bytes |

The public half (`publicKeysOf`) is `{ pub, epub, qpub, kpub }`. `pub` is the pair's identity: other
specs (PeerPigeon peer IDs, PigeonIdP accounts) refer to an owner by it.

2.2 A reader MUST check that a public key is a point on P-256 (not the point at infinity), and that a
private key is 32 bytes and a valid scalar, before using it. Post-quantum keys MUST have their exact
sizes.

2.3 **From a password** (`derivePair(password, salt)`): the same password and salt MUST always give the
same pair.
- The password, normalized to NFC, MUST be at least 16 UTF-8 bytes. The salt (text, NFC, as UTF-8; or
  bytes) MUST be unique to the user (for example the account name) and MUST NOT be empty.
- Each key is PBKDF2-HMAC-SHA256 of the password, 600,000 iterations (or more, if asked), 32 bytes,
  with these salts (`|` and the user's salt appended to a label):
  - `priv`: `unsea/v2/signing|<salt>`
  - `epriv`: `unsea/v2/encryption|<salt>`
  - `qpriv`: `unsea/v3/pq-signing|<salt>`
  - `kpriv`: `unsea/v3/pq-encryption-a|<salt>` followed by `unsea/v3/pq-encryption-b|<salt>` (two
    32-byte results, concatenated into the 64-byte seed)
- A result that isn't a valid P-256 scalar is an error, not retried.

*Vectors:* `derivePair`.

2.4 **1.x keys** (`derivePair(password, { legacyUnsalted: true })`): the password NFC-normalized and
trimmed, salts `signing-v1` and `encryption-v1`, 300,000 iterations, no post-quantum keys. This form
exists only to recover 1.x keys and upgrade them (§0.4). *Vectors:* `derivePairLegacy`.

2.5 **Random** (`generateRandomPair()`): P-256 keys and seeds from a cryptographic random source.

## 3. Signatures

3.1 What is signed is the message's bytes (§1.2), every one of them.

3.2 **ECDSA** (classic): ECDSA over P-256 of SHA-256(message bytes), with deterministic nonces
(RFC 6979). The signature is the 64-byte compact form `r ‖ s`, with **low S**, in base64url. A verifier
MUST accept only that encoding: no DER, no high S. So each message has exactly one valid signature
per key. *Vectors:* `ecdsa`.

3.3 **Hybrid** (required for new signatures, §0.2): `pq1.<ecdsa>.<mldsa>`.
- Signed bytes `B` = UTF-8 `unsea/v3/hybrid`, one zero byte, SHA-256(UTF-8 of `<pub>|<qpub>`), then the
  message bytes.
- `<ecdsa>`: as in §3.2, over `B`.
- `<mldsa>`: ML-DSA-65 signature of `B` with context string `unsea/v3/hybrid`, base64url.
- Binding both public keys into `B` means neither half can be paired with another key's half, and the
  ECDSA half is not a valid plain signature on the message.

*Vectors:* `hybrid` (ML-DSA signing is randomized: the vector is checked by verifying it).

3.4 **Verifying.** Given `{ pub, qpub }`, a verifier MUST accept only a hybrid signature, and only if
both halves verify. Given `pub` alone, it accepts only a plain ECDSA signature. A post-quantum
signer's signature therefore can't be stripped down to its classic half.

## 4. Sealing

4.1 Sealing encrypts a message to a recipient's public keys with AES-256-GCM (96-bit IV, 128-bit tag).
The key comes from HKDF-SHA256 with salt `unsea/v2/hkdf`. The **context** string below is both
the HKDF info and the AES-GCM additional data, so every field in it is authenticated. ECDH shared
secrets are the x coordinate (32 bytes).

4.2 **Version 2** (classic; read, not written for recipients with `kpub`):
`{ v: 2, ciphertext, iv, sender, timestamp }`
- `sender` is a fresh ephemeral P-256 public key (`x.y`). `timestamp` is milliseconds since the epoch
  (an integer).
- HKDF input: the ECDH secret of the ephemeral key and the recipient's `epub`.
- Context: `unsea/v2/meta|<sender>|<recipient epub>|<timestamp>`

4.3 **Version 3** (hybrid; required when the recipient has `kpub`, §0.3):
`{ v: 3, ciphertext, iv, sender, kem, timestamp }`
- `kem`: an ML-KEM-768 ciphertext (1088 bytes), encapsulated to the recipient's `kpub`.
- HKDF input: the ECDH secret followed by the ML-KEM shared secret. The key stays safe while either
  holds.
- Context: `unsea/v3/meta|<sender>|<recipient epub>|<binding>|<timestamp>`, where `<binding>` is
  base64url SHA-256(`kpub` bytes ‖ `kem` bytes).
- Opening needs the recipient's `kpriv`; `epriv` alone MUST NOT open it.

4.4 **Version 1** (unsea 1.x; read only): no `v` field; AES key = SHA-256(ECDH secret); no additional
data. Its timestamp is not authenticated and MUST NOT be trusted.

4.5 **Sender to receiver** (`encryptBySenderForReceiver`), for two parties who both have keys: the ECDH
secret of the sender's `epriv` and the receiver's `epub`, with no ephemeral key.
- Version 2: `{ v: 2, ciphertext, iv }`, context `unsea/v2/pair|<sender epub>|<receiver epub>`.
- Version 3 (receiver has `kpub`, §0.3): `{ v: 3, ciphertext, iv, kem }`, context
  `unsea/v3/pair|<sender epub>|<receiver epub>|<binding>`.
- The context names the direction, so a message can't be bounced back to its sender as if the other
  side wrote it.
- Version 3 keeps the content post-quantum confidential, but who sent it rests on P-256 alone. When the
  sender must be authenticated against a quantum attacker, the sender MUST also sign the message (§3.3).

*Vectors:* `seal` (v1, v2, v3), `pair` (v2, v3). Sealing is randomized: the vectors are checked by
opening them.

4.6 A reader MUST refuse a payload whose `v` is not 1 (absent), 2 or 3, and MUST check that
`timestamp` is a safe integer (v2, v3).

## 5. Password encryption

5.1 `encryptWithPassword(value, password)` seals any JSON value (and keys at rest, §7):
`{ encrypted: true, v: 3, kdf: 'argon2id', m, t, p, salt, iv, data }`
- Key: Argon2id of the password (UTF-8), the 16-byte random `salt`, `m` = 19456 KiB, `t` = 2, `p` = 1,
  32 bytes.
- `data`: AES-256-GCM of the UTF-8 JSON of the value, 12-byte random `iv`, no additional data.

5.2 Opening MUST refuse Argon2id parameters out of range before doing any work: `m` from 19456 to
262144, `t` from 1 to 16, `p` from 1 to 4. A wrong password MUST fail (the GCM tag), never return
garbage.

5.3 Older records MUST still open:
- version 2: PBKDF2-HMAC-SHA256 with the stored `iterations`;
- version 1: the same with no `iterations` field, meaning 100,000.

Fewer than 100,000 iterations MUST be refused.

*Vectors:* `password` (v3, v2).

## 6. Proof of work

6.1 The work hash is SHA-256 of UTF-8 `<data>:<nonce>`. `data` is a string; any other value is its
JSON. A proof meets difficulty `d` (1 to 64) when the hash, in lowercase hex, starts with `d` zeros.

6.2 `generateWork` tries nonces from 0 upward and returns the first that meets the difficulty (default
4), as `{ data, nonce, hash (base64url), hashHex, difficulty, timestamp, ... }`.

6.3 A verifier sets the minimum difficulty it requires. The difficulty claimed in a proof is only a
claim. A verifier MAY also require `timestamp` to be no more than `maxAgeMs` old and no more than 60 s
in the future.

6.4 A **signed** proof adds `signature` over the string
`unsea/v2/work|` + JSON of `[data, nonce, hash, difficulty, timestamp]`. A verifier MUST check the
signature over that string, built from the proof itself, never over a `signedPayload` the prover
supplied.

*Vectors:* `work` (deterministic: the nonce, hash and hashHex), `signedWork`.

## 7. Keys at rest

7.1 Private keys MUST NOT be stored unencrypted unless the caller explicitly asks
(`allowUnencrypted`); stored keys are sealed as in §5.

7.2 On a device: IndexedDB, under the caller's name (`saveKeys` / `loadKeys`). In a browser session:
`sessionStorage` key `unsea.<alias>` (`save` / `recall`).

7.3 **Export**: a P-256 private key to a JWK (`kty: EC`, `crv: P-256`, `x`, `y`, `d`), or to PEM
(PKCS#8 PrivateKeyInfo wrapping an RFC 5915 ECPrivateKey with its public key, the layout WebCrypto
exports). Importing MUST refuse anything that isn't exactly a P-256 key, and MUST refuse a JWK or PEM
whose public key doesn't match its private key. *Vectors:* `export`.

7.4 **Device keys.** A key pair MAY be kept on a device with no password, sealed by a **device key**:
an AES-256-GCM key made with the platform's own WebCrypto as not extractable (`extractable: false`, usages
`encrypt` and `decrypt`). The device key is stored as a `CryptoKey` object beside what it seals, in
IndexedDB under the caller's name (`saveDeviceKeys` / `loadDeviceKeys`; `clearKeys` removes it).

7.5 **The stored record** is the object

    { v: 1, kind: "device", key: <the CryptoKey>, iv: "<12 bytes>", ct: "<ciphertext>" }

where `ct` is AES-GCM under `key`, with `iv` (12 random bytes, new for every save) and additional data
the UTF-8 string `unsea/v1/device-keys|<name>`, of the UTF-8 JSON of the key pair. `iv` and `ct` are
base64url (§1.1). Because the name is in the additional data, a record copied under another name does
not open.

7.6 Saving MUST refuse, and loading MUST refuse, where the platform has no WebCrypto of its own (§8):
UnSea's own AES-GCM cannot make a key that the page cannot read out, and storing its key would write the
key's bytes beside what it seals. An implementation MUST NOT fall back to unencrypted or password
storage instead.

7.7 Saving MUST refuse a key pair that lacks any of `priv`, `qpriv` or `kpriv` (§0.1).

7.8 Loading MUST refuse a record that is not as in §7.5 (another `v` or `kind`, a `key` that is not a
non-extractable AES-GCM `CryptoKey`), or that does not open. `loadKeys` (§7.2) MUST refuse a device
record rather than read it as an unencrypted one.

7.9 *Note (what a device key protects, and what it doesn't):* a device key is what a page can have
when its user enters no password and holds no passkey. It keeps the private keys out of the stored
record's plain text, and the page itself can never export the device key. It does **not** protect them
from code running on the page, which can load the pair as the page does. On disk, the WebCrypto
specification lets a browser store a non-extractable key's bytes as they are, so a copy of the browser's
files may reveal it; Safari (WebKit) wraps stored keys with a master key it keeps in the Keychain, which
other browsers are not known to do. The pair is lost if the browser clears the site's storage; Safari does
so after 7 days of use without visiting the site, except for a web app added to the Home Screen.

## 8. Without WebCrypto

8.1 Where `crypto.subtle` is missing (a page served over plain http), UnSea MUST use its own
implementations of SHA-256, HKDF, PBKDF2 and AES-GCM, and MUST produce byte-identical results: data made
one way opens the other way. `test/vectors.test.js` runs both ways.

8.2 A random source (`crypto.getRandomValues`) is still required. Without one, UnSea MUST fail rather
than use a weaker source.

## 9. Test vectors

`spec/vectors.json`, made by `scripts/make-vectors.mjs` and checked by `test/vectors.test.js`, with and
without WebCrypto. They cover §1.3, §2.3, §2.4, §3.2–3.4, §4.2–4.5, §5.1–5.3, §6.2–6.4 and §7.3.

Device keys (§7.4–§7.8) have no vectors: a record holds a `CryptoKey`, which exists only on the device
that made it. `test/device-keys.test.js` holds those sections.

A vector MUST NOT be changed or removed: data made with it may exist. A format change adds vectors
(re-run the script, which keeps the existing ones), and every old vector must keep passing.
