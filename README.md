# @norastech/keyauth

Accounts that exist the moment someone lands on your site. No sign-up form, no email, no password:
a key generated in the browser **is** the account. Post-quantum (ML-DSA-65, FIPS 204) by default.

```ts
import { ensureAccount, hasAccount } from "@norastech/keyauth/client";

// One click: the visitor browses without an account until they ask for one
if (await hasAccount()) await ensureAccount({ app: "myapp" }); // on page load: returning visitors sign in
button.onclick = () => ensureAccount({ app: "myapp" });   // "Create account": one click, no form

// Or on arrival: every visitor has an account from the first page load
await ensureAccount({ app: "myapp" });
```

That is the whole sign-up. The key stays in this browser; the server only ever sees its public half
and a signature over a one-time challenge. While the session cookie lives, a page load signs nothing.

## How it works

1. The browser makes a 32-byte seed (once) and derives an ML-DSA-65 key pair from it.
2. It asks the server for a nonce, signs it, and posts `{ publicKey, nonce, signature }`.
3. The server checks the nonce is fresh and unused and the signature is valid, then opens a session.

The same seed signs in on any device. Move it as 24 words (BIP39), or back it up behind a passkey.

## Server

One handler for every route, one SQLite file for storage:

```ts
// lib/auth.ts
import { DatabaseSync } from "node:sqlite"; // Node 22.13+; on Bun: import { Database } from "bun:sqlite"
import { createKeyauth } from "@norastech/keyauth/handler";
import { sqliteStore } from "@norastech/keyauth/sqlite";

export const auth = createKeyauth({
  store: sqliteStore(new DatabaseSync("app.db")),
  app: "myapp",
  trustProxy: "x-forwarded-for", // the header your reverse proxy appends the client address to
});

// app/api/auth/[...action]/route.ts (Next.js)
export const POST = (req: Request) => auth.handle(req);

// or Bun.serve, which knows the client address itself: no trustProxy needed
Bun.serve({ fetch: (req, server) => auth.handle(req, server) });

// anywhere on the server: a Request, or in a Next.js server component `await headers()`
const account = await auth.account(request); // { id, accountId, publicKey, createdAt } or null
```

Routes, all `POST {basePath}/…`: `challenge`, `register`, `login`, `session`, `rotate`, `logout`, `vault`, `vault/open`.

`sqliteStore` creates its `keyauth_*` tables on first use and runs the file in WAL mode with a 5 s busy timeout, so two processes (a rolling deploy) can share it. Your own tables reference `account.id`; it stays the same when the account changes key.

Defaults that are on without configuration:

- Same-origin only: a cookie request from another site (by `Sec-Fetch-Site` / `Origin`) gets 403, so no login CSRF. `Origin: null` is refused.
- JSON only (415 otherwise) and a 16 KB body cap (413).
- Session cookie `__Host-keyauth` over HTTPS (also behind a proxy that sends `x-forwarded-proto`): `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`. Over HTTPS only that name is read, so a sibling subdomain can't plant a session. Plain `keyauth` on http for local development.
- Signing in replaces the browser's previous session; signing out deletes it.
- Rate limits per client address: 60 challenges/min, 10 sign-ups/10 min, 30 sign-ins/min, answered with 429 and `Retry-After`. The address comes from the runtime (Bun.serve) or the one header `trustProxy` names (for `x-forwarded-for`, its last entry, the one your proxy appended). Next.js (`next start`, `next dev`) fills `x-forwarded-for` only when the request has none, so without a proxy in front the client picks its own address and the limits stop nothing. Behind Cloudflare use `cf-connecting-ip`, or every visitor shares Cloudflare's address. Headers no proxy overwrites are the client's to forge, so none is trusted by default, and with no address the handler throws rather than limit nobody or everybody. The counts live in one process' memory: with several processes pass your own `rateLimit`, or `false`.
- Key rotation needs the current key's signature, not just a session (see Client).

Options: `basePath`, `view(account)` (what the client gets as `user`), `onRegister` (refuse with a Response: a failed bot check; two racing sign-ups of one key both run it), `sessionTtlMs`, `trustProxy`, `rateLimit`.

Clients without cookies (a browser extension, a native app) send `session: "token"` in the body and get `{ user, token }`, then `Authorization: Bearer <token>`. Token requests never read or set the cookie. Read them with `auth.account(request, { allowBearer: true })` only on routes where a bearer token should count.

### Your own storage

`createKeyauth` takes any object with the store methods (`ChallengeStore`, `SessionStore`, `AccountStore`, `VaultStore`). `memoryStore()` (from `@norastech/keyauth/server`) is for tests. Three rules matter: `takeChallenge` deletes and returns in one step (`DELETE … RETURNING`), `createAccount` inserts only if the account id is new (`ON CONFLICT DO NOTHING`), and `rotateKey` swaps the key, retires the old one and deletes the account's sessions and vaults in one transaction. `src/sqlite.ts` is the reference.

The lower-level functions (`createChallenge`, `proveKey`, `proveRotation`, `createSession`, `sessionUser`, `endSession`, `putVault`) are exported from `@norastech/keyauth/server` for frameworks that don't speak `Request`/`Response`.

## Client

| | |
|---|---|
| `ensureAccount(opts)` | sign in, or create the account on the first visit; returns `{ state, user }`, state being `created`, `signed-in` or `locked` |
| `hasAccount(opts)` | this browser holds a key (for one-click sign-up) |
| `signIn(keyOrWords, opts)` | another device: the key or its 24 words (either algorithm) |
| `signOut(opts)` | ends the session and forgets the key here |
| `exportKey(opts)` | the key, to show as 24 words |
| `rotateKey(opts)` | move the account to a new key when the old one may have leaked |
| `lockWithPasskey(opts)` | keep only a passkey-sealed copy here (and on the server, as a backup) |
| `unlock(opts)` | open a locked key with its passkey and sign in |
| `restoreWithPasskey(opts)` | a new device: pick the passkey, get the account back, still locked |

Options: `basePath` (default `/api/auth`), `app`, `algorithm`, `store`, `fetch`. The passkey ones also take `rpName` and `userName`. Anything that opens a passkey must run from a click.

`ensureAccount` is safe to call from several places at once (React StrictMode, two tabs): they share
one outcome. A new key is kept before the server hears of it, so a failed sign-up retries with the same
key. `signIn` replaces the key this browser holds, usually the account made on arrival: offer a backup
first if it matters.

**Where the key lives.** By default in IndexedDB, encrypted under a non-extractable AES key stored next
to it (`browserSeedStore`). The seed is never plaintext in storage, so tools that sweep localStorage or
storage dumps for keys find nothing. It does not stop a script running in your page (it can use the same
CryptoKey) or a copy of the browser profile (the AES key is on that disk too). A plaintext key an earlier
version left in `localStorage` moves over on first read; pass `browserSeedStore("yourapp.seed")` to adopt
your own key name (a key with no recorded algorithm is read as ed25519).

**Locking with a passkey** is what protects the key from a script in the page: after `lockWithPasskey`
this browser keeps only the copy sealed by the passkey's PRF output, and opening it shows the passkey
prompt. `ensureAccount` never opens it: with no live session it returns `{ state: "locked" }`; call
`unlock()` from a button.

**Rotation.** `rotateKey` makes a new key (of `algorithm`, so an ed25519 account can move to
ml-dsa-65), signs the change with the old key, and the server moves the account: same `account.id`,
every session ended, the old key answers 410 `key-replaced` everywhere. Old backups go stale: show
the new 24 words and lock with a passkey again. If the reply is lost, the next `ensureAccount` settles
which key won.

## Backups

- `@norastech/keyauth/recovery-phrase`: `seedToWords`, `wordsToSeed` (standard BIP39, checksum catches typos and swapped words), plus a 3-question "did you write it down" quiz.
- Passkey: the client's `lockWithPasskey` / `restoreWithPasskey` use the handler's `vault` routes. `@norastech/keyauth/passkey` has the pieces (`createPasskeyVault`, `openWithPasskey`, `sealSeed`, `openSeed`) for your own routes.

## Algorithms

| | Public key | Signature | |
|---|---|---|---|
| `ml-dsa-65` (default) | 1952 B | 3309 B | post-quantum, FIPS 204, via `@noble/post-quantum` |
| `ed25519` | 32 B | 64 B | for accounts made before; WebCrypto |

Public keys are tagged (`ml-dsa-65:…`); an untagged key is read as ed25519. `accountId(publicKey)` gives a
short stable id (SHA-256) to store and put in URLs. One seed derives an independent key per algorithm.

## Security notes

- The ready-made handler covers CSRF, content type, body size, cookie flags and rate limits (see Server). If you write your own routes, do the same.
- An unlocked key can be read by any script in your page (XSS). Keep a strict CSP, offer `lockWithPasskey`, and give users a backup.
- Whoever holds the key can rotate it first. Rotation helps when a leak is suspected, not after the thief used it.
- With your own routes: store the canonical key `proveKey` returns, not the request's string, and key users by your own id with `accountId` unique, as the handler does.

Errors are `KeyauthError` with a stable `code` (and `detail`), so you can word them in your own language.

Runs in browsers, Node 22+ (`node:sqlite` from 22.13), Bun and workers. `@noble/post-quantum` has not had an independent audit yet.

MIT
