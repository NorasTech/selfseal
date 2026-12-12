---
name: selfseal
description: Add accounts without sign-up to a web app with the selfseal library (npm `selfseal`). Use when a project wants passwordless, email-free accounts, "an account the moment someone lands", one-click sign-up, keys kept in the browser, 24-word recovery, passkey-locked keys or post-quantum (ML-DSA) sign-in, or when it already imports `selfseal/*`.
---

# selfseal

A key made in the browser is the account. The server stores only the public key and checks a
signature over a one-time challenge; after that a session cookie carries the user. No form, no
email, no password. ML-DSA-65 by default.

Read `docs/server.md`, `docs/client.md` and `docs/security.md` in this repo before changing
defaults. They are the source of truth; this file is the shortest correct path.

## 1. Install

```sh
npm install selfseal   # or: bun add selfseal
```

Node 22.13+, Bun, browsers and workers. Server code imports `selfseal/handler` and
`selfseal/sqlite`; browser code imports `selfseal/client`. Never import a server module into a
client bundle.

## 2. Server: one module, one route

```ts
// lib/auth.ts
import { DatabaseSync } from "node:sqlite"; // Bun: import { Database } from "bun:sqlite"
import { createSelfseal } from "selfseal/handler";
import { sqliteStore } from "selfseal/sqlite";

export const auth = createSelfseal({
  store: sqliteStore(new DatabaseSync("app.db")),
  app: "myapp",                  // the same string the client passes
  trustProxy: "x-forwarded-for", // the header YOUR proxy sets; see step 4
});
```

Mount every route at `basePath` (default `/api/auth`):

```ts
// Next.js: app/api/auth/[...action]/route.ts
import { auth } from "@/lib/auth";
export const POST = (req: Request) => auth.handle(req);

// Bun.serve: pass the server so the handler knows the socket address
Bun.serve({ fetch: (req, server) => auth.handle(req, server) });
```

Read the signed-in account anywhere on the server:

```ts
const account = await auth.account(request);         // a Request
const account = await auth.account(await headers());  // a Next.js server component
if (!account) return new Response(null, { status: 401 });
```

Store `account.id` in your own tables. It survives key rotation; `accountId` does not.

## 3. Client: pick one entry

```ts
import { ensureAccount, hasAccount } from "selfseal/client";

// Account on arrival: every visitor gets one, silently
const { state, user } = await ensureAccount({ app: "myapp" });

// Or one click: sign returning visitors in, create on demand
if (await hasAccount()) await ensureAccount({ app: "myapp" });
button.onclick = () => ensureAccount({ app: "myapp" });
```

`state` is `created`, `signed-in` or `locked`. On `locked`, show a button that calls `unlock()`;
never call it on page load, it opens a passkey prompt.

Offer a backup soon after `created`: `exportKey()` gives the 24 words to show once,
`lockWithPasskey()` seals the key behind a passkey. Without a backup, a cleared browser loses the
account; there is no reset by email.

Other client calls: `signIn(keyOrWords)` on a new device, `signOut()`, `signOutEverywhere()`, `rotateKey()`,
`unlock()`, `restoreWithPasskey()`. All take `{ app, basePath, algorithm, store, fetch }`.

## 4. Before shipping: check these

- **Client address.** Rate limits count per address. Behind a proxy set `trustProxy` to the header it
  writes; behind Cloudflare use `"cf-connecting-ip"`. Next.js alone keeps a client-sent
  `x-forwarded-for`, so with no proxy in front the limits can be dodged. With Bun.serve pass
  `server` instead. With no address at all the handler throws on purpose.
- **Several processes.** Built-in limits live in one process's memory; pass `rateLimit` (your shared
  limiter) or `false` when you run more than one.
- **Same origin only.** The auth routes refuse cross-site cookie requests (403) and non-JSON bodies
  (415). Call them from the same origin with `fetch`, not from a form or another domain.
- **CSP.** An unlocked key is readable by any script on the page. Keep a strict Content Security
  Policy and offer `lockWithPasskey()`.
- **`app` matches.** The server's `app` and every client call's `app` must be the same string, or
  every sign-in fails as a bad signature.

## 5. Your own database

`sqliteStore` covers SQLite (WAL, tables created on first use). For another database implement the
store interfaces and keep three operations atomic: `takeChallenge` (delete and return in one step),
`createAccount` (insert only if new), `rotateKey` (one transaction). Copy the shape of
`src/sqlite.ts`, and run the repo's `storeContract()` tests (`tests/store-contract.ts`) against your
store.

## Don't

- Don't add an email or password field "as a fallback"; recovery is the 24 words or the passkey.
- Don't build a "your devices" list from sessions: every device holds the same key and signs back in. Offer `signOutEverywhere()` for stolen cookies and the passkey lock for lost devices.
- Don't send the seed, the words or `exportKey()` output to your server or analytics.
- Don't key your data on `accountId` or the public key.
- Don't change `app` after launch: existing signatures and sessions stop matching.
- Don't disable rate limits in production without a replacement.

## Errors

Client calls throw `SelfsealError`, with a stable `code`, or `SelfsealHttpError` for a failed
request, with `status` and the response `body`. Branch on `code` or `status`, never on the message.
