# Server

`createSelfseal(options)` returns `{ handle, account }`. `handle(request, peer?)` answers every route;
`account(source, { allowBearer })` reads the signed-in account.

## Routes

All `POST {basePath}/…`: `challenge`, `session`, `register`, `login`, `rotate`, `logout`, `logout-all`,
`vault`, `vault/open`. Anything else gets 404; other methods get 405.

## Options

| | |
|---|---|
| `store` | Challenge, session, account and vault storage. `sqliteStore(db)` or your own. |
| `app` | Separates signatures between apps. Must match the client's `app`. |
| `basePath` | Where the routes live. Default `/api/auth`. |
| `view(account)` | What the client receives as `user`. Default: `{ id }` only; add fields here deliberately. |
| `onRegister(ctx)` | Runs before an account is created; return a `Response` to refuse (a failed bot check). Two racing sign-ups of one key both run it. |
| `sessionTtlMs` | Session lifetime. Default 365 days. |
| `trustProxy` | `"x-forwarded-for"`, `"x-real-ip"` or `"cf-connecting-ip"`: the header your proxy sets. |
| `rateLimit` | Your own limiter, or `false`. Default: in-memory limits. |

## Defaults

- **Same origin.** A cookie request from another site (by `Sec-Fetch-Site`, else `Origin` against
  `Host`) gets 403, so there is no login CSRF. `Origin: null` is refused. `challenge` is exempt; it
  grants nothing.
- **Body.** JSON only (415 otherwise), at most 16 KB, counted in bytes while streaming (413).
- **Cookie.** `__Host-selfseal` over HTTPS, including behind a proxy that sends
  `x-forwarded-proto`: `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`. Over HTTPS only that name is
  read, so a sibling subdomain can't plant a session. Plain `selfseal` over http, for local
  development. Signing in replaces the browser's previous session; signing out deletes it.
- **Rate limits.** 60 challenges a minute, 30 sign-ins a minute, 10 sign-ups per 10 minutes, per
  client address, answered with 429 and `Retry-After`.

## The client's address

Rate limits are only as good as the address they count. The handler takes it from:

- **Bun.serve**: `auth.handle(req, server)`. The runtime knows the socket; nothing to configure.
- **A proxy**: `trustProxy` names the one header it sets. For `x-forwarded-for` the last entry is
  used, the one your proxy appended.

Next.js (`next start`, `next dev`) fills `x-forwarded-for` only when the request has none, so without
a proxy in front the client picks its own address and the limits stop nothing. Behind Cloudflare use
`cf-connecting-ip`, or every visitor shares Cloudflare's address. With no address at all the handler
throws rather than limit nobody or everybody.

Counts live in one process' memory. With several processes pass your own `rateLimit`, or `false`.

## Reading the account

```ts
const account = await auth.account(request);        // a Request
const account = await auth.account(await headers()); // a Next.js server component
```

It returns `{ id, accountId, publicKey, createdAt }` or `null`. With bare headers the scheme comes from
`x-forwarded-proto`, which Next always sets; without it only the `__Host-` cookie counts.

Reference `account.id` from your own tables. It stays the same when the account changes key;
`accountId` (a hash of the current key) does not.

## Clients without cookies

A browser extension or a native app sends `session: "token"` in the body and gets `{ user, token }`,
then sends `Authorization: Bearer <token>`. Token requests never read or set the cookie. Read them with
`auth.account(request, { allowBearer: true })`, only on routes where a bearer token should count.

## SQLite

`sqliteStore(db, { prefix = "selfseal_" })` takes `node:sqlite`'s `DatabaseSync` or `bun:sqlite`'s
`Database`. It creates its tables on first use and runs the file in WAL mode with a 5 s busy timeout,
so two processes (a rolling deploy) can share it.

Importing the module that opens the database runs at build time too: `next build` creates the file.

## Your own storage

`createSelfseal` takes any object with the store methods (`ChallengeStore`, `SessionStore`,
`AccountStore`, `VaultStore`). `memoryStore()` from `selfseal/server` is for tests.
`SessionStore.deleteSessions(userId)` deletes every session of an account (`logout-all`).

Three operations must be atomic:

- `takeChallenge` deletes and returns in one step (`DELETE … RETURNING`), so a nonce works once.
- `createAccount` inserts only if the account id is new (`ON CONFLICT DO NOTHING`).
- `rotateKey` swaps the key, retires the old one, and deletes the account's sessions and vaults in one
  transaction. It refuses a target key that is taken or retired.

`src/sqlite.ts` is the reference. The underlying functions (`createChallenge`, `proveKey`,
`proveRotation`, `createSession`, `sessionUser`, `endSession`, `endAllSessions`, `putVault`) are exported from
`selfseal/server` for frameworks that don't speak `Request`/`Response`.
