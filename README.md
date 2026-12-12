<img src="assets/logo.svg" width="56" height="56" alt="">

# selfseal

Accounts without sign-up. A key made in the browser is the account: no form, no email, no password.
Post-quantum by default (ML-DSA-65).

```sh
npm install selfseal
```

## Client

```ts
import { ensureAccount, hasAccount } from "selfseal/client";

// Create an account when the visitor asks for one
if (await hasAccount()) await ensureAccount({ app: "myapp" });
button.onclick = () => ensureAccount({ app: "myapp" });

// Or give every visitor one on arrival
await ensureAccount({ app: "myapp" });
```

The key never leaves the browser. The server sees its public half and a signature over a one-time
challenge; while the session lasts, nothing is signed at all.

| | |
|---|---|
| `ensureAccount()` | Sign in, or create the account. Returns `{ state, user }`: `created`, `signed-in` or `locked`. |
| `hasAccount()` | Whether this browser holds a key. |
| `signIn(keyOrWords)` | Sign in on another device with the key or its 24 words. |
| `signOut()` | End the session and forget the key here. |
| `signOutEverywhere()` | End every session of the account; keep the key here. |
| `exportKey()` | The key, to show as 24 words. |
| `rotateKey()` | Move the account to a new key. |
| `lockWithPasskey()` | Keep only a passkey-sealed copy. |
| `unlock()` | Open a locked key with its passkey. |
| `restoreWithPasskey()` | Get the account back on a new device. |

Every function takes `{ app, basePath = "/api/auth", algorithm, store, fetch }`. More in
[docs/client.md](docs/client.md).

## Server

```ts
// lib/auth.ts
import { DatabaseSync } from "node:sqlite"; // Bun: import { Database } from "bun:sqlite"
import { createSelfseal } from "selfseal/handler";
import { sqliteStore } from "selfseal/sqlite";

export const auth = createSelfseal({
  store: sqliteStore(new DatabaseSync("app.db")),
  app: "myapp",
  trustProxy: "x-forwarded-for",
});
```

```ts
// Next.js: app/api/auth/[...action]/route.ts
export const POST = (req: Request) => auth.handle(req);

// Bun
Bun.serve({ fetch: (req, server) => auth.handle(req, server) });

// The signed-in account, from a Request or `await headers()`
const account = await auth.account(request);
```

Same-origin only, JSON only, an `HttpOnly` `__Host-` cookie and rate limits are on by default.
Options, proxies and writing your own store: [docs/server.md](docs/server.md).

## Keeping the key

The key lives encrypted in IndexedDB. `lockWithPasskey()` seals it behind a passkey, `rotateKey()`
moves the account to a new key, and `/recovery-phrase` turns it into 24 words. Every device holds the
same key, so ending a session doesn't remove a device; the passkey lock is what protects a lost one. What each protects
against, and what it doesn't: [docs/security.md](docs/security.md).

## Algorithms

| | Public key | Signature |
|---|---|---|
| `ml-dsa-65` (default) | 1952 B | 3309 B |
| `ed25519` | 32 B | 64 B |

One seed derives an independent key per algorithm. An untagged public key is read as ed25519.

## Before you ship

- Rate limits need the client's address. Behind a proxy, `trustProxy` names the header it sets;
  Next.js alone does not overwrite `x-forwarded-for`, so without a proxy it can be forged. Behind
  Cloudflare use `cf-connecting-ip`.
- An unlocked key is readable by any script in the page. Keep a strict CSP and offer
  `lockWithPasskey()`; encryption in IndexedDB does not stop a script running in your origin.
- Writing your own store: taking a challenge, creating an account and rotating a key must each be
  atomic. `src/sqlite.ts` is the reference.

## Roadmap

- A Postgres store alongside SQLite.
- A shared rate limiter for apps that run several processes.
- `useAccount()` for React, and ready-made pieces for showing and checking the 24 words.
- WebCrypto's own ML-DSA once browsers and runtimes ship it, replacing the JavaScript implementation.
- One key across sites, held by a browser extension or a remote signer, as an opt-in mode the user
  chooses. Signatures will be bound to the real origin, so one site can't reuse another's.

## For coding agents

[`skills/selfseal/SKILL.md`](skills/selfseal/SKILL.md) is an agent skill for wiring selfseal into an
app: `npx skills add NorasTech/selfseal`.

## Notes

- Runs in browsers, Node 22.13+, Bun and workers.
- Errors are `SelfsealError` with a stable `code`.
- ML-DSA comes from `@noble/post-quantum`, which has not had an independent audit.

MIT
