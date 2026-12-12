# Client

Everything is in `selfseal/client`.

## Options

Every function takes:

| | |
|---|---|
| `app` | Must match the server's `app`. Default `"selfseal"`. |
| `basePath` | Where the server's routes live. Default `/api/auth`. |
| `algorithm` | For new keys. Default `ml-dsa-65`. |
| `store` | Where the key is kept. Default `browserSeedStore()`. |
| `fetch` | Your own fetch, for tests or a native shell. |

`lockWithPasskey` also takes `rpName` and `userName`. Anything that opens a passkey must run from a
click.

## Signing in

`ensureAccount()` signs in, or creates the account if this browser has no key. It returns
`{ state: "created" | "signed-in", user }`, or `{ state: "locked", user: null }` for a key locked with
a passkey and no live session.

- While the session cookie lives, it is one request and nothing is signed.
- A new key is stored before the server hears of it, so a failed sign-up retries with the same key.
  If the key can't be stored, no account is created.
- Concurrent calls (React StrictMode, two tabs) share one result.

`ensureAccount({ register })` adds fields to the sign-up body, such as a bot-check token for the
server's `onRegister`.

`hasAccount()` answers without a request: use it to sign returning visitors in on page load while
leaving account creation to a button.

`signIn(keyOrWords)` signs in on another device with the key or its 24 words, whichever algorithm it
uses. It replaces the key this browser holds, often an account made on arrival, so offer a backup
first if that one matters.

`signOut()` ends the session and forgets the key in this browser.

`signOutEverywhere()` ends every session of the account, on every device, and keeps the key here
(`ensureAccount()` brings this device back). A device that still holds the key signs back in too, so
it is for stolen cookies and shared computers, not lost devices: see [security.md](security.md).

## Backups

`exportKey()` returns the key. `selfseal/recovery-phrase` turns it into words and back:

- `seedToWords(key)` and `wordsToSeed(text)`: standard BIP39. The checksum catches typos and swapped
  words; case, numbering and line breaks are tolerated.
- `quizPositions` and `quizChoices`: a three-question "did you write it down" check.

## Passkeys

`lockWithPasskey()` seals the key with the passkey's PRF output, keeps only that sealed copy in this
browser, and stores it on the server as a backup. `unlock()` opens it, with the passkey prompt.
`restoreWithPasskey()` gets the account back on a new device; it stays locked.

`selfseal/passkey` has the parts (`createPasskeyVault`, `openWithPasskey`, `sealSeed`,
`openSeed`) for your own routes.

## Rotation

`rotateKey()` makes a new key (of `algorithm`, so an ed25519 account can move to ml-dsa-65) and signs
the change with the old one. The server moves the account: same `account.id`, every session ended,
the old key answered with 410 `key-replaced` everywhere.

If the reply is lost, the new key is kept as pending and the next `ensureAccount()` settles which one
won. Old backups go stale: show the new 24 words, and lock with a passkey again.

## Storage

`browserSeedStore(name = "selfseal.seed")` keeps the key in IndexedDB, encrypted under a
non-extractable AES-GCM key. A plaintext key an earlier version left in `localStorage` under the same
name moves over on first read; a key with no recorded algorithm is read as ed25519.

`memorySeedStore()` is for tests. Any object with `read`, `write` and `clear` works.

## Errors

Failures throw `SelfsealError` with a stable `code` (`storage-unavailable`, `no-key`,
`rotation-pending`, …) and `SelfsealHttpError` with the server's `status` and response `body`
(`{ error }`), so you can word them in your own language.
