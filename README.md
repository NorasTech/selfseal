# @norastech/keyauth

Accounts that exist the moment someone lands on your site. No sign-up form, no email, no password:
a key generated in the browser **is** the account. Post-quantum (ML-DSA-65, FIPS 204) by default.

```ts
import { ensureAccount, storedSeed } from "@norastech/keyauth/client";

// One click: the visitor browses without an account until they ask for one
if (storedSeed()) await ensureAccount({ app: "myapp" }); // on page load: returning visitors sign in
button.onclick = () => ensureAccount({ app: "myapp" });   // "Create account": one click, no form

// Or on arrival: every visitor has an account from the first page load
await ensureAccount({ app: "myapp" });
```

That is the whole sign-up. The key stays in this browser; the server only ever sees its public half
and a signature over a one-time challenge.

## How it works

1. The browser makes a 32-byte seed (once) and derives an ML-DSA-65 key pair from it.
2. It asks the server for a nonce, signs it, and posts `{ publicKey, nonce, signature }`.
3. The server checks the nonce is fresh and unused and the signature is valid, then opens a session.

The same seed signs in on any device. Move it as 24 words (BIP39), or back it up behind a passkey.

## Server

One handler for all four routes, one SQLite file for storage:

```ts
// app/api/auth/[action]/route.ts (Next.js); Bun.serve, Hono and workers take the same handler
import { Database } from "bun:sqlite"; // or: import { DatabaseSync } from "node:sqlite"
import { createKeyauth } from "@norastech/keyauth/handler";
import { sqliteStore } from "@norastech/keyauth/sqlite";

export const auth = createKeyauth({ store: sqliteStore(new Database("app.db")), app: "myapp" });
export const POST = auth.handle;

// anywhere on the server
const account = await auth.account(request); // { id, accountId, publicKey, createdAt } or null
```

`sqliteStore` creates its `keyauth_*` tables on first use. Your own tables reference `account.id`.

Defaults that are on without configuration:

- Same-origin only: a cross-site request (by `Sec-Fetch-Site` / `Origin`) gets 403, so no login CSRF. `allowedOrigins` admits your other origins.
- JSON only (415 otherwise) and a 16 KB body cap (413).
- Session cookie `__Host-keyauth` over HTTPS (also behind a proxy that sends `x-forwarded-proto`): `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`. Plain `keyauth` on http for local development.
- Signing in replaces the browser's previous session; signing out deletes it.
- Rate limits per client address: 60 challenges/min, 10 sign-ups/10 min, 30 sign-ins/min, answered with 429 and `Retry-After`. The address comes from your proxy's headers (`cf-connecting-ip`, `x-real-ip`, the last `x-forwarded-for` entry). With no proxy in front those headers are the client's to forge: pass `clientKey` from your runtime (Bun: `(req) => server.requestIP(req)?.address`). The counts live in one process' memory: with several processes pass your own `rateLimit`, or `false`.

Options: `basePath`, `view(account)` (what the client gets as `user`), `onRegister` (refuse with a Response: a failed bot check), `sessionTtlMs`, `allowedOrigins`, `rateLimit`, `clientKey`.

Clients without cookies (a browser extension, a native app) send `session: "token"` in the body and get `{ user, token }`; read it with `auth.account(request, { allowBearer: true })` only on routes where a bearer token should count.

### Your own storage

`createKeyauth` takes any object with the store methods (`ChallengeStore`, `SessionStore`, `AccountStore`; `VaultStore` for passkey backups). `memoryStore()` is for tests. Two rules matter: `takeChallenge` deletes and returns in one step (`DELETE … RETURNING`), and `createAccount` inserts only if the account id is new (`ON CONFLICT DO NOTHING`).

The lower-level functions (`createChallenge`, `proveKey`, `createSession`, `sessionUser`, `endSession`, `putVault`) are exported from `@norastech/keyauth/server` for frameworks that don't speak `Request`/`Response`.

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

- The ready-made handler covers CSRF, content type, body size, cookie flags and rate limits (see Server). If you write your own routes, do the same.
- The seed sits in `localStorage`, so an XSS bug can read it. Keep a strict CSP, and give users a backup (words or passkey).
- With your own routes: store the canonical key `proveKey` returns, not the request's string, and key users by your own id with `accountId` unique, as the handler does.

Errors are `KeyauthError` with a stable `code` (and `detail`), so you can word them in your own language.

Runs in browsers, Node 22+, Bun and workers. `@noble/post-quantum` has not had an independent audit yet.

MIT
