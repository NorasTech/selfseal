# @norastech/keyauth

Accounts that exist the moment someone lands on your site. No sign-up form, no email, no password:
a key generated in the browser **is** the account. Post-quantum (ML-DSA-65, FIPS 204) by default.

```ts
// app.tsx: on page load
import { ensureAccount } from "@norastech/keyauth/client";

const { created, user } = await ensureAccount({ app: "myapp" }); // first visit: account created; later: signed in
```

That is the whole sign-up. The key stays in this browser; the server only ever sees its public half
and a signature over a one-time challenge.

## How it works

1. The browser makes a 32-byte seed (once) and derives an ML-DSA-65 key pair from it.
2. It asks the server for a nonce, signs it, and posts `{ publicKey, nonce, signature }`.
3. The server checks the nonce is fresh and unused and the signature is valid, then opens a session.

The same seed signs in on any device. Move it as 24 words (BIP39), or back it up behind a passkey.

## Server

Four routes. Storage is yours: three small async interfaces (`ChallengeStore`, `SessionStore`,
`VaultStore`); `memoryStore()` covers tests and local development.

```ts
import { createChallenge, createSession, endSession, memoryStore, proveKey } from "@norastech/keyauth/server";

const store = memoryStore(); // production: implement the interfaces over your database
const app = "myapp"; // same value on the client: signatures can't be replayed across apps

// POST /api/auth/challenge
return Response.json({ nonce: await createChallenge(store) });

// POST /api/auth/register  (and /login: the same proof, then look the account up instead of creating it)
const proof = await proveKey(store, await req.json(), { app });
if (!proof.ok) return Response.json({ error: proof.reason }, { status: proof.reason === "bad-request" ? 400 : 401 });
const user = await db.createUser({ accountId: proof.accountId, publicKey: proof.publicKey }); // login: 404 when not found
const { token, expiresAt } = await createSession(store, user.id);
// set `token` as an httpOnly cookie; read it back with sessionUser(store, token)

// POST /api/auth/logout
await endSession(store, token);
```

`/login` must answer **404** for an unknown key: `ensureAccount` then registers it again under the same key.
Add your own bot check to `/register`; extra fields arrive via `ensureAccount({ register: { captcha } })`.

### Tables (SQL)

```sql
CREATE TABLE challenges (nonce TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE vaults (credential_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, iv TEXT NOT NULL, ciphertext TEXT NOT NULL, created_at INTEGER NOT NULL);
```

`takeChallenge` must delete and return in one step (`DELETE … RETURNING expires_at`), so a nonce is spent once.

## Client

| | |
|---|---|
| `ensureAccount(opts)` | sign in, or create the account on the first visit |
| `signIn(keyOrWords, opts)` | another device: the key or its 24 words |
| `signOut(opts)` | ends the session and forgets the key here |
| `storedSeed(opts)` | the key in this browser, to show or back up |

Options: `basePath` (default `/api/auth`), `app`, `algorithm`, `storage`, `storageKey`, `fetch`.

`ensureAccount` is safe to call from several places at once (React StrictMode, two tabs): they share
one sign-up. It checks storage is writable before creating anything. `signIn` replaces the key this
browser holds, usually the account made on arrival: offer a backup of `storedSeed()` first if it matters.

## Backups

- `@norastech/keyauth/recovery-phrase`: `seedToWords`, `wordsToSeed` (standard BIP39, checksum catches typos and swapped words), plus a 3-question "did you write it down" quiz.
- `@norastech/keyauth/passkey`: `protectWithPasskey` seals the seed with a passkey's PRF output (AES-256-GCM); post the returned blob to a route that calls `putVault`. `restoreFromPasskey` opens it on a new device.

## Algorithms

| | Public key | Signature | |
|---|---|---|---|
| `ml-dsa-65` (default) | 1952 B | 3309 B | post-quantum, FIPS 204, via `@noble/post-quantum` |
| `ed25519` | 32 B | 64 B | for accounts made before; WebCrypto |

Public keys are tagged (`ml-dsa-65:…`); an untagged key is read as ed25519. `accountId(publicKey)` gives a
short stable id (SHA-256) to store and put in URLs. One seed derives an independent key per algorithm.

## Security notes

- Rate-limit `/challenge` and `/register` per IP: each call writes a row.
- Accept `/login` and `/register` only as `application/json` from your own origin (check `Origin` or
  `Sec-Fetch-Site`), or a cross-site form can sign a visitor into another account.
- Session cookie: `HttpOnly`, `Secure`, `SameSite=Lax`.
- The seed sits in `localStorage`, so an XSS bug can read it. Keep a strict CSP, and give users a backup (words or passkey).
- `proveKey` returns the canonical key: store that, not the request's string. Key your users by your own
  id and keep `accountId` as a unique column, so a key can be replaced later.

Errors are `KeyauthError` with a stable `code` (and `detail`), so you can word them in your own language.

Runs in browsers, Node 22+, Bun and workers. `@noble/post-quantum` has not had an independent audit yet.

MIT
