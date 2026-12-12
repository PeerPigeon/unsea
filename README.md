# Unsea

> Cryptographic toolkit for identity, signing, encryption and portable key management, for Node.js and
> browsers. P-256 keys with post-quantum hybrids (ML-DSA-65, ML-KEM-768), built on WebCrypto and noble;
> it also works on plain-http pages, which have no WebCrypto.

```html
<script type="module">
	import * as unsea from "https://unpkg.com/unsea/dist/unsea.mjs";

	const keys = await unsea.generateRandomPair();
	console.log(keys);
</script>
```

## 🔐 Features

- 🔑 Random key pairs, or pairs derived from a passphrase and a per-user salt: P-256 signing (`pub`/`priv`)
  and encryption (`epub`/`epriv`) keys, plus post-quantum ML-DSA-65 (`qpub`/`qpriv`) and ML-KEM-768
  (`kpub`/`kpriv`) keys, always used together with the P-256 ones
- #️⃣ SHA-256 hashing for text and binary input, with hex, base64url or byte output
- ✍️ Signing and verification: ECDSA, or hybrid ECDSA + ML-DSA when the pair has post-quantum keys
- 🔒 Encryption and decryption (ECDH, plus ML-KEM when the recipient has a `kpub`; HKDF-SHA256 and AES-GCM),
  with the sender's key and a timestamp authenticated
- 💬 Sender-to-receiver encryption for private chat between known keys
- 🔁 Export and import of private keys as JWK and PEM (PKCS#8)
- 💾 Password-encrypted key storage in IndexedDB and sessionStorage (Argon2id, then AES-256-GCM)
- ⛏️ Proof of work, plain or signed
- ⚙️ One ES module (`dist/unsea.mjs`) for Node.js 20+ and modern browsers

## 📦 Installation

```bash
npm install unsea
```

Or import it from a CDN:

```html
<script type="module">
	import * as unsea from "https://esm.sh/unsea/dist/unsea.mjs";
	// or "https://cdn.jsdelivr.net/npm/unsea/dist/unsea.mjs"
</script>
```

Unsea is an ES module only: use `import` (in Node.js, or in a `<script type="module">` on a page).

## 🧪 Example Usage

```js
import {
	sha256,
	generateRandomPair,
	derivePair,
	publicKeysOf,
	signMessage,
	verifyMessage,
	encryptMessageWithMeta,
	decryptMessageWithMeta,
	getSecurityInfo,
} from "unsea";

const routingKey = await sha256("freertc:network:room"); // hex

const keys = await generateRandomPair();
// or, the same keys every time from the same passphrase and salt:
const derived = await derivePair(
	"your-long-and-high-entropy-passphrase",
	"alice" // per-user salt, such as the user's alias (required)
);

const msg = "Hello, Unsea!";
const sig = await signMessage(msg, keys); // hybrid: "pq1.<ECDSA>.<ML-DSA>"
const valid = await verifyMessage(msg, sig, publicKeysOf(keys)); // true

const encrypted = await encryptMessageWithMeta(msg, publicKeysOf(keys)); // anyone's public keys
const decrypted = await decryptMessageWithMeta(encrypted, keys); // the recipient's whole pair

console.log({ valid, decrypted }, getSecurityInfo());
```

`publicKeysOf(pair)` is what a pair can share: `pub`, `epub`, `qpub` and `kpub`.

## 💬 Private Chat Encryption

For messages between two known keys:

```js
import { generateRandomPair, encryptBySenderForReceiver, decryptBySenderForReceiver } from "unsea";

const alice = await generateRandomPair();
const bob = await generateRandomPair();

// Alice encrypts for Bob with her private key and Bob's public key
const encrypted = await encryptBySenderForReceiver("Secret message", alice.epriv, bob.epub);

// Bob decrypts with Alice's public key and his private key
const decrypted = await decryptBySenderForReceiver(encrypted, alice.epub, bob.epriv);
```

- 🔒 **Authenticated**: only Alice's key could have made it, and only Bob's can open it
- 🔁 **Direction-bound**: Alice → Bob and Bob → Alice use different keys
- 🆚 **vs `encryptMessageWithMeta`**: no ephemeral key or metadata, so a smaller payload
- ⚛️ Pass Bob's public keys as an object (`publicKeysOf(bob)`, with his `kpub`) instead of `bob.epub` and
  the content stays post-quantum confidential; Bob then decrypts with his whole pair (`bob`, not
  `bob.epriv`). The sender is still authenticated by P-256 only (see below)

## 🔁 Export / Import Keys

```js
const pem = await exportToPEM(keys.priv);
const restoredPriv = await importFromPEM(pem);

const jwk = await exportToJWK(keys.priv);
const restoredFromJwk = await importFromJWK(jwk);
```

## 💾 Key Storage (Browser Only)

In IndexedDB, until it is cleared:

```js
await saveKeys("profile1", keys, "your-strong-password");
const loaded = await loadKeys("profile1", "your-strong-password");
await clearKeys("profile1");
```

In sessionStorage, until the tab closes (like Gun SEA's `user.recall()`):

```js
await save(alice, "alice", "alice-password");
const recalledAlice = await recall("alice", "alice-password"); // the pair, or null

clear("alice"); // one alias
clear(null); // every unsea.* entry
```

- Both need a password: records are sealed with Argon2id (19 MiB, 2 passes) and AES-256-GCM, because
  any script on the page can read the browser's storage. Records written by 1.x and 2.x (PBKDF2) still open.
- Unencrypted records must be asked for: `saveKeys("profile", keys, null, { allowUnencrypted: true })`,
  and the same option on `loadKeys`, `save` and `recall`.
- In Node.js, `save` and `recall` return `null`; `saveKeys` and `loadKeys` need IndexedDB.
- To seal keys yourself, for any storage: `encryptWithPassword(value, password)` and
  `decryptWithPassword(record, password)`.

### Device keys: no password, this device only

For apps whose users should type no password and hold no passkey (spec §7.4–§7.9):

```js
const keys = await generateRandomPair();
await saveDeviceKeys("me", keys);           // sealed by a key the page can never read out
const again = await loadDeviceKeys("me");   // the pair, or undefined if there is none
await clearKeys("me");
```

- The pair is sealed with AES-256-GCM under a key that the browser's WebCrypto made non-extractable,
  stored in IndexedDB beside it. It needs a secure page (https or localhost): without the browser's own
  WebCrypto both calls refuse.
- What it protects: the stored record holds no private key in plain text, and the page can never export
  the device key. What it doesn't: code running on the page can load the pair as your page does. On disk,
  Safari wraps stored keys with a master key in the Keychain; other browsers may keep the key's bytes as
  they are.
- The keys exist on this device only. If the browser clears the site's storage, they are gone (Safari
  does so after 7 days of use without visiting the site, unless the site is added to the Home Screen).
- The pair must have its post-quantum private keys. `loadKeys` refuses a device record.

## 🧩 Message Metadata Format

```json
{
	"v": 3,
	"ciphertext": "...",
	"iv": "...",
	"sender": "...",
	"kem": "...",
	"timestamp": 1723981192738
}
```

The key comes from HKDF-SHA256 over the ECDH shared secret (and, in version 3, the ML-KEM one), bound
to the sender's and the recipient's public keys. `sender` and `timestamp` are authenticated as AES-GCM
additional data: changing either makes decryption fail. Encrypting to keys without a `kpub` gives version 2
(no `kem`). Payloads without `v` come from unsea 1.x; they still decrypt, but their timestamp is not
authenticated.

## ⛏️ Proof of Work

```js
// For rate limiting, anti-spam, etc.
const data = { challenge: "computational_proof", user: "alice" };
const work = await generateWork(data, 4, 1_000_000); // difficulty, most iterations
// { data, nonce, hash, hashHex: '0000a1b2c3...', difficulty: 4, timestamp, duration, hashRate }

// The verifier sets the minimum difficulty (default 4); the difficulty in the proof is only what
// the prover claims.
const verification = await verifyWork(work, { minDifficulty: 4, maxAgeMs: 60_000 });
console.log(verification.valid); // true

// Signed: the signature covers this exact proof
const signedWork = await generateSignedWork(data, keys.priv, 4);
const signedVerification = await verifySignedWork(signedWork, keys.pub, { minDifficulty: 4 });
console.log(signedVerification.valid); // true
```

## ⚛️ Post-Quantum Hybrid Keys

A large quantum computer would break P-256: anyone holding a public key could work out its private key.
Since 3.0 every key pair also carries post-quantum keys, always used together with the P-256 ones
(hybrid), so a pair stays as strong as the stronger of the two.

| Field | Algorithm | Stored as |
| --- | --- | --- |
| `qpub` / `qpriv` | ML-DSA-65 (FIPS 204) signing | public key / 32-byte seed |
| `kpub` / `kpriv` | ML-KEM-768 (FIPS 203) encryption | public key / 64-byte seed |

```js
const older = upgradePair(oldPair); // same pub, adds post-quantum keys
const p256Only = await generateRandomPair({ postQuantum: false });
```

- Signing with a pair that has `qpriv` gives a hybrid signature; signing with a private key string
  (`keys.priv`) gives a plain ECDSA one.
- Both halves sign a digest of both public keys with the message, so neither half can be reused alone
  or paired with another key's half.
- A verifier given `{ pub, qpub }` accepts only hybrid signatures, so a signer's post-quantum key cannot
  be stripped. Given only `pub`, it accepts only plain ones.
- Encrypting to keys with a `kpub` gives a version 3 payload, which only the whole pair (with `kpriv`)
  decrypts; `epriv` alone is refused.
- `encryptBySenderForReceiver` with a receiver `kpub` keeps the content post-quantum confidential, but
  the sender is authenticated by P-256 only; sign the message with the sender's pair when the sender must
  be post-quantum authenticated too.

## ⚙️ Internals

- Bundled by Vite into one module with static imports: nothing is fetched at run time
- WebCrypto `subtle` for hashing, HKDF, PBKDF2 and AES-GCM where the page has it; `@noble/hashes` and
  `@noble/ciphers` where it does not (below)
- `@noble/curves` for P-256, `@noble/post-quantum` for ML-DSA and ML-KEM, `@noble/hashes` for Argon2id
- Base64url for keys, IVs and signatures

### Pages without WebCrypto (plain http)

Browsers give `crypto.subtle` only to secure pages: https, or localhost. A page opened at a plain-http
address, such as a dev server reached by its LAN IP from a phone, has none. Unsea then runs SHA-256,
HKDF, PBKDF2 and AES-GCM on noble instead, with the same results: what one side encrypts or seals, the
other opens.

Libraries built on unsea can use the same thing in place of `crypto.subtle`:

```js
import { getSubtle, hasNativeSubtle } from 'unsea';

const digest = await getSubtle().digest('SHA-256', bytes); // WebCrypto's own when there is one
```

The stand-in covers SHA-256 digests, raw AES-GCM, HKDF and PBKDF2 keys, HKDF and PBKDF2 derivation, and
AES-GCM encryption. Anything else throws `NotSupportedError`.

## 🛡️ Security

- **Exact messages**: signed and encrypted byte for byte, with no trimming or normalization
- **Authenticated encryption metadata**: HKDF-SHA256 keys bound to both public keys; sender and timestamp
  authenticated by AES-GCM; private-chat keys differ per direction
- **Post-quantum hybrids**: ML-DSA-65 and ML-KEM-768 alongside P-256; both must hold
- **Salted password-derived keys**: `derivePair` needs a per-user salt (PBKDF2-SHA256, 600,000 iterations)
- **Encrypted key storage by default**: `saveKeys` and `save` need a password (Argon2id, then AES-256-GCM)
- **Proofs of work the verifier controls**: the verifier sets the minimum difficulty, and a signed proof's
  signature covers that exact proof
- **Strict key handling**: real PKCS#8 parsing, public keys checked to be on P-256, one signature encoding
  (compact, low S)

See [SECURITY.md](SECURITY.md) for more detail and the fixes in each version.

## ⬆️ Upgrading from 2.x

| Change | What to do |
| --- | --- |
| New pairs have `kpub`, so messages encrypted to a whole pair are version 3 | Decrypt with the pair (`decryptMessageWithMeta(payload, pair)`), not `pair.epriv` alone; upgrade every party that decrypts |
| Hybrid signatures need `{ pub, qpub }` to verify | Pass both public keys (`publicKeysOf(pair)`); a bare `pub` only verifies plain signatures |
| Password-sealed records are Argon2id (`v: 3`) | 2.x cannot open them; 3.x opens 2.x and 1.x records |

## ⬆️ Upgrading from 1.x

2.0.0 fixed several security problems, and some fixes change behaviour:

| Change | What to do |
| --- | --- |
| `derivePair(password)` needs a salt | Pass a per-user salt: `derivePair(password, alias)`. This gives new keys; to reproduce 1.x keys (to migrate), use `derivePair(password, { legacyUnsalted: true })` |
| Messages are no longer trimmed or NFC-normalized before signing or encrypting | Signatures made by 1.x over text with leading or trailing whitespace, or non-NFC text, no longer verify; sign the exact text |
| Encrypted payloads are version 2 (`v: 2`) or later | Newer versions decrypt 1.x payloads; 1.x cannot decrypt newer ones, so upgrade every party that decrypts |
| `verifyWork` / `verifySignedWork` enforce a minimum difficulty (default 4) | Pass `{ minDifficulty }` for lower difficulties; signed proofs from 1.x no longer verify |
| `saveKeys`, `save` need a password; `loadKeys`, `recall` refuse unencrypted records | Pass a password, or `{ allowUnencrypted: true }` to read old records and save them again encrypted |
| `save` and `recall` are async | `await` them |
| `importFromPEM` only accepts well-formed P-256 PKCS#8 | Keys exported by unsea or WebCrypto import as before |
| Signatures must be the 64-byte compact form with low S | Signatures from `signMessage` are already in that form |

## 🛠️ Development

```bash
git clone https://github.com/PeerPigeon/unsea.git
cd unsea
npm install

npm run dev                # a test page at http://localhost:5173/, with the library on window.unsea
npm run build              # dist/unsea.mjs
npm test                   # builds, then runs the tests
npm run test:no-webcrypto  # the tests again with crypto.subtle taken away
npm run example            # example/example.js
npm run security:audit
```

```
unsea/
├── src/index.js        # the library
├── src/subtle.js       # the WebCrypto stand-in on noble
├── dist/unsea.mjs      # the built module (npm run build)
├── example/index.html  # the browser test page (npm run dev)
├── example/example.js  # Node.js examples
└── test/               # tests
```

Every push and pull request to `main` runs CI (`.github/workflows/ci.yml`): a dependency audit, the tests on Linux,
Windows and macOS, browser tests in Chromium, Firefox and WebKit, and a check of the packed package. See
[.github/CICD_README.md](.github/CICD_README.md).

## License

MIT © 2025 Daniel Raeder
