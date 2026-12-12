# AGENTS.md: UnSea

UnSea is PeerPigeon's cryptography: key pairs, signatures, sealing to a recipient, password
encryption and proof of work, in the browser and in Node, with post-quantum keys alongside the
classic ones. Everything else in PeerPigeon signs and seals through it, so a change here is a change
to every app's data.

## The spec

[`spec/unsea.md`](spec/unsea.md), revision 2, with its test vectors in [`spec/vectors.json`](spec/vectors.json)
(checked by `test/vectors.test.js`, with and without WebCrypto). Chapters: 0 post-quantum is required,
1 encodings, 2 key pairs, 3 signatures, 4 sealing, 5 password encryption, 6 proof of work, 7 keys at
rest, 8 without WebCrypto, 9 test vectors.

## Rules specific to UnSea

- **Formats are forever.** Data sealed or signed today must open or verify with every later version.
  New algorithms are added beside old ones, with a version field; nothing is removed while data made
  with it can still exist.
- **Test vectors are the conformance test.** Every format change adds vectors (`npm run vectors` keeps
  the existing ones and adds what is missing); the old vectors are never edited and keep passing.
- **No new dependency** without a reason in the pull request: crypto code is audited by what it pulls
  in. Prefer WebCrypto; fallbacks must give byte-identical results.
- **Never log keys or plaintext,** not even in tests' failure messages.
- Argon2id parameters and PoW difficulty are part of the format: changing them is a breaking change.

## Commands

- `npm test`: builds, then runs `test/test.js`, the post-quantum and no-WebCrypto tests, and the vectors.
- `npm run test:no-webcrypto`: the same with WebCrypto taken away.
- `npm run build`: Vite library build to `dist/` (what is published).
- `npm run vectors`: builds, then adds missing vectors to `spec/vectors.json`.

## Used by

PeerPigeon (signing, sealing, peer identity), PigeonIdP (account keys and records), freertc (relay
and peer identity), and every app through them. A format change needs their pull requests too.
## How work is done here: the spec comes first

The spec in `spec/` is the contract. The code implements it, and the tests prove it.

1. **Read the spec section** that covers what you are changing before touching code. If none
   covers it, the change starts with a new section.
2. **A change to behaviour that other implementations or other repos can see** (a wire format, a
   field, a signature input, a default that peers rely on, an error answer) changes the spec in the
   same pull request. Spec first, code second, in that order of commits.
3. **Normative words** follow RFC 2119: MUST, MUST NOT, SHOULD, SHOULD NOT, MAY. Use them only for
   what a conforming implementation is held to. Explanation goes in non-normative notes.
4. **Every MUST has a test** that names its section, e.g. `test('§6.2 a record without a signature is refused', …)`.
   A MUST with no test is a bug in the tests.
5. **Section numbers are stable.** Don't renumber; add new sections at the end of their chapter and
   mark withdrawn ones `Withdrawn in revision N`.
6. **Revisions are additive.** Each spec has a revision number and a changelog at its top. A change
   that an older peer would reject or misread is a breaking change: it needs a new major version of
   the format (its version field), a transition period where both are accepted, and a note in the
   changelog saying when the old one stops being accepted.
7. **When code and spec disagree,** don't silently pick one. Say which is wrong in the pull request
   and fix that one, with a test.
8. **Don't guess.** Check the spec, the code and the tests; run the code to see what it does. If
   something is still unclear, ask rather than assume.

## Rules that hold across every PeerPigeon repo

- **Relays introduce peers and nothing more.** A relay MUST NOT store application data, accounts,
  messages or files, and MUST NOT reveal a peer's private IP address. No TURN server.
- **No polling.** Changes are pushed when they happen (events, server push), never fetched on a timer
  to find out whether something changed.
- **Post-quantum is required, not optional.** New key pairs and accounts carry post-quantum keys
  (ML-DSA-65, ML-KEM-768); new signatures are hybrid and new sealed messages use the hybrid format.
  Classic-only (P-256 alone) formats are read, so old data keeps working, and never written for new data.
  See UnSea's spec, §0.
- **Storage servers hold ciphertext and hashes** wherever the data is private; they can't read it.
- **Signatures are checked by whoever receives the data**, never trusted because of where it came from.
- **Tests never reach public relays or storage servers.** Run a local relay and storage server on
  127.0.0.1 (see Testing). Never load-test or soak the public relays.
- **Commits** are authored by the maintainer (Daniel Raeder). Don't re-author commits, and don't set an
  AI as author or committer. Commit messages say what changed and why, in plain words.
- **`main` publishes to npm** (release.yml). Don't push to `main` without the maintainer's go-ahead;
  public repos follow the maintainer's push hours.

## Before you finish

- [ ] The spec section is updated (or a new one added), with its revision and changelog bumped if the
      behaviour others see changed.
- [ ] Every new or changed MUST has a test naming its section, and the whole suite passes.
- [ ] Nothing reached a public relay or storage server while testing.
- [ ] The README still matches (examples, options, defaults).
- [ ] Repos that depend on this one are named in the pull request, with what they need to change.
