# Security

## What the server holds

- The account's public key and its `accountId` (SHA-256 of the key).
- Retired keys, so a replaced key is refused everywhere.
- The SHA-256 of each session token, never the token.
- Challenges: five minutes, single use.
- Passkey vaults: the key sealed with a passkey's PRF output, which the server cannot open.

No secret that signs in is stored on the server.

## Where the key lives

By default the key is in IndexedDB, encrypted under a non-extractable AES-GCM key stored next to it.
The key is never plaintext in storage, so tools that sweep `localStorage` or storage dumps find
nothing.

That is all it protects against. A script running in your page can use the same AES key, and a copy of
the browser profile carries the AES key too.

## Locking with a passkey

`lockWithPasskey()` is what protects the key from a script in the page. Afterwards the browser keeps
only the copy sealed by the passkey, and opening it needs the passkey prompt. `ensureAccount()` never
opens it on its own.

## Rotation

`rotateKey()` needs the current key's signature, not just a session, so a script that has taken over a
session can't move the account to its own key. The swap is one transaction: the old key is retired,
every session and vault is deleted, and the account id stays.

Rotation helps when a leak is suspected. Whoever holds the key can rotate first, so it does not help
after a thief has used it. For a device that may be lost, the passkey lock is the defence that holds:
an unlocked key on a lost device is the account.

## Sessions are not devices

Every device of an account holds the same key. `signOutEverywhere()` ends every session, which helps
with a stolen cookie or a shared computer where the key was never kept or is passkey-locked. A device
that still holds an unlocked key signs straight back in on its next visit, so ending its session does
not remove it. Don't present a session list as "your devices".

## Checklist

- Keep a strict Content Security Policy. An unlocked key is readable by any script in the page.
- Offer a passkey lock and a 24-word backup. A lost key with no backup is a lost account.
- Set `trustProxy` to a header your proxy actually sets (see [server.md](server.md)).
- Writing your own routes: cover same-origin, content type, body size, cookie flags and rate limits as
  the handler does. Store the canonical key `proveKey` returns, not the request's string, and keep
  `accountId` unique.

## Dependencies

ML-DSA-65 comes from `@noble/post-quantum`, which has had its author's own audit but no independent
one yet. Ed25519 and everything else uses WebCrypto.
