# selfseal

Accounts without sign-up. A key made in the browser is the account: no form, no email, no password.
Post-quantum by default (ML-DSA-65).

```sh
npm install @norastech/selfseal
```

## Client

```ts
import { ensureAccount, hasAccount } from "@norastech/selfseal/client";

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
import { createSelfseal } from "@norastech/selfseal/handler";
import { sqliteStore } from "@norastech/selfseal/sqlite";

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

Same-origin only, JSON only, `HttpOnly` `__Host-` cookie and rate limits are on by default.
Rate limits need the client's address: behind a proxy, `trustProxy` names the header it sets.
More in [docs/server.md](docs/server.md).

## Keeping the key

The key lives encrypted in IndexedDB. `lockWithPasskey()` seals it behind a passkey, `rotateKey()`
moves the account to a new key, and `/recovery-phrase` turns it into 24 words. What each protects
against, and what it doesn't, is in [docs/security.md](docs/security.md).

## Algorithms

| | Public key | Signature |
|---|---|---|
| `ml-dsa-65` (default) | 1952 B | 3309 B |
| `ed25519` | 32 B | 64 B |

One seed derives an independent key per algorithm. An untagged public key is read as ed25519.

## Notes

- Runs in browsers, Node 22.13+, Bun and workers.
- Errors are `SelfsealError` with a stable `code`.
- ML-DSA comes from `@noble/post-quantum`, which has not had an independent audit.

MIT
