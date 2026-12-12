// The browser half. ensureAccount() is the whole sign-up: call it when the page loads (or on a
// "Create account" click) and the visitor has an account, no form and no password.
import { KeyauthError } from "./errors.js";
import { accountId, ALGORITHMS, authMessage, DEFAULT_ALGORITHM, generateSeed, rotateMessage, seedToKeys, signMessage, type Algorithm } from "./keys.js";
import { browserSeedStore, type Held, type SeedRecord, type SeedStore } from "./seed-store.js";

export type ClientOptions = {
  /** Where the app mounted its routes (createKeyauth). Default "/api/auth". */
  basePath?: string;
  /** Must match the server's `app` (domain separation of signatures). Default "keyauth". */
  app?: string;
  /** Key type for accounts created here and for new keys from rotateKey. Default ml-dsa-65. */
  algorithm?: Algorithm;
  /** Where the key is kept. Default: browserSeedStore("keyauth.seed"), encrypted in IndexedDB. */
  store?: SeedStore;
  fetch?: typeof fetch;
};

export type PasskeyOptions = ClientOptions & { rpName: string; userName: string };

export type AccountState<User> = { state: "created" | "signed-in"; user: User } | { state: "locked"; user: null };

export class KeyauthHttpError extends Error {
  override name = "KeyauthHttpError";
  constructor(
    message: string,
    readonly status: number,
    readonly body: unknown,
  ) {
    super(message);
  }
}

let defaultStore: SeedStore | undefined;
const storeOf = (o: ClientOptions): SeedStore => o.store ?? (defaultStore ??= browserSeedStore());

async function post<T>(o: ClientOptions, route: string, body?: unknown): Promise<T> {
  const res = await (o.fetch ?? globalThis.fetch)(`${o.basePath ?? "/api/auth"}/${route}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body ?? {}),
    // A hung request would hold the sign-up lock for every tab.
    signal: AbortSignal.timeout(15_000),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new KeyauthHttpError(typeof data?.error === "string" ? data.error : `HTTP ${res.status}`, res.status, data);
  return data as T;
}

const statusOf = (e: unknown) => (e instanceof KeyauthHttpError ? e.status : 0);

async function signedChallenge({ seed, algorithm }: Held, o: ClientOptions) {
  const { publicKey } = await seedToKeys(seed, algorithm);
  const { nonce } = await post<{ nonce: string }>(o, "challenge");
  return { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, o.app), algorithm) };
}

const login = async <User>(held: Held, o: ClientOptions) => post<User>(o, "login", await signedChallenge(held, o));

/** The signed-in account, or null when there is no session (401). */
async function currentSession<User>(o: ClientOptions): Promise<User | null> {
  try {
    return await post<User>(o, "session");
  } catch (e) {
    if (statusOf(e) === 401) return null;
    throw e;
  }
}

// One change at a time per store: across tabs with Web Locks, within a page by sharing the promise.
const inFlight = new Map<string, Promise<unknown>>();
function exclusive<T>(o: ClientOptions, run: () => Promise<T>): Promise<T> {
  const name = storeOf(o).name;
  const pending = inFlight.get(name);
  if (pending) return pending as Promise<T>;
  const locks = (globalThis.navigator as Navigator | undefined)?.locks;
  const p = (locks ? (locks.request(name, run) as Promise<T>) : run()).finally(() => inFlight.delete(name));
  inFlight.set(name, p);
  return p;
}

/** True when this browser holds a key (readable or passkey-locked). One-click sign-up: run ensureAccount on load only then. */
export async function hasAccount(o: ClientOptions = {}): Promise<boolean> {
  return (await storeOf(o).read()) !== null;
}

/**
 * Signs this browser in, creating the account on the first visit. A live session answers at once,
 * signing nothing. `register` adds fields to the sign-up body (a bot-check token, a name). A key
 * locked with a passkey is never opened here, since that needs a click: the state is "locked";
 * call unlock() from a button. Concurrent calls, in this page or other tabs, share one outcome.
 * A key replaced from another device throws KeyauthHttpError 410 "key-replaced".
 */
export function ensureAccount<User = unknown>(o: ClientOptions & { register?: Record<string, unknown> } = {}): Promise<AccountState<User>> {
  return exclusive(o, async () => {
    const live = await currentSession<User>(o);
    if (live !== null) return { state: "signed-in", user: live };

    const store = storeOf(o);
    let record = await store.read();

    if (record?.next) {
      // A key change whose answer never arrived: the new key works if the server took it.
      const { next, ...before } = record;
      try {
        const user = await login<User>(next, o);
        await store.write({ kind: "seed", ...next });
        return { state: "signed-in", user };
      } catch (e) {
        if (statusOf(e) !== 404) throw e;
        await store.write((record = before));
      }
    }
    if (record?.kind === "locked") return { state: "locked", user: null };

    if (record) {
      try {
        return { state: "signed-in", user: await login<User>(record, o) };
      } catch (e) {
        if (statusOf(e) !== 404) throw e; // 410 (replaced elsewhere) is never signed up again
      }
    } else {
      // Kept before the server hears of it: a failed sign-up retries with the same key, and a
      // browser that can't keep a key fails here, before any account exists.
      record = { kind: "seed", seed: generateSeed(), algorithm: o.algorithm ?? DEFAULT_ALGORITHM };
      await store.write(record);
    }
    const user = await post<User>(o, "register", { ...o.register, ...(await signedChallenge(record, o)) });
    return { state: "created", user };
  });
}

// A key from another device doesn't say its algorithm; the server knows which one has an account.
async function loginAnyAlgorithm<User>(seed: string, o: ClientOptions): Promise<{ user: User; algorithm: Algorithm }> {
  const first = o.algorithm ?? DEFAULT_ALGORITHM;
  const order = [first, ...ALGORITHMS.filter((a) => a !== first)];
  for (const [i, algorithm] of order.entries()) {
    try {
      return { user: await login<User>({ seed, algorithm }, o), algorithm };
    } catch (e) {
      if (statusOf(e) !== 404 || i === order.length - 1) throw e;
    }
  }
  throw new KeyauthError("no-key"); // unreachable: the loop returns or throws
}

/**
 * Signs in with a key from another device: the key itself or its 24 words. It replaces the key
 * this browser holds (often an account ensureAccount made on arrival): offer a backup first if
 * that account matters.
 */
export async function signIn<User = unknown>(input: string, o: ClientOptions = {}): Promise<User> {
  // The wordlist loads only when words were entered; a key has no spaces.
  const seed = /\s/.test(input.trim()) ? await (await import("./recovery-phrase.js")).wordsToSeed(input) : input.trim();
  return exclusive(o, async () => {
    const { user, algorithm } = await loginAnyAlgorithm<User>(seed, o);
    await storeOf(o).write({ kind: "seed", seed, algorithm });
    return user;
  });
}

/** Ends the session and forgets the key in this browser. Without a backup, the account is gone for this device. */
export async function signOut(o: ClientOptions = {}): Promise<void> {
  await post(o, "logout");
  await storeOf(o).clear();
}

async function heldKey(record: SeedRecord | null, o: ClientOptions): Promise<Held> {
  if (!record) throw new KeyauthError("no-key");
  if (record.kind === "seed") return { seed: record.seed, algorithm: record.algorithm };
  const { openWithPasskey } = await import("./passkey.js");
  return { seed: await openWithPasskey(record, o), algorithm: record.algorithm };
}

/** The key, to show as 24 words or save elsewhere. A locked key asks for its passkey: call from a click. */
export async function exportKey(o: ClientOptions = {}): Promise<string> {
  return (await heldKey(await storeOf(o).read(), o)).seed;
}

/**
 * Moves the account to a new key (of `algorithm`: an ed25519 account can move to ml-dsa-65). Use it
 * when the key may have leaked. Every session ends, the old key stops working everywhere (410), and
 * old backups go stale: make the 24 words and any passkey again; the new key is not locked.
 * A locked key asks for its passkey first: call from a click.
 */
export function rotateKey<User = unknown>(o: ClientOptions = {}): Promise<User> {
  return exclusive(o, async () => {
    const store = storeOf(o);
    const original = await store.read();
    const current = await heldKey(original, o);
    const next: Held = { seed: generateSeed(), algorithm: o.algorithm ?? DEFAULT_ALGORITHM };
    // Kept before sending, beside the record as it was (a locked key stays locked): if the answer
    // is lost, the next ensureAccount settles which key won.
    await store.write({ ...original!, next });
    try {
      const proof = await signedChallenge(next, o);
      const user = await post<User>(o, "rotate", {
        ...proof,
        previousKey: (await seedToKeys(current.seed, current.algorithm)).publicKey,
        previousSignature: await signMessage(current.seed, rotateMessage(proof.nonce, await accountId(proof.publicKey), o.app), current.algorithm),
      });
      await store.write({ kind: "seed", ...next });
      return user;
    } catch (e) {
      // A refusal means the old key stands, as it was stored; a lost answer stays pending.
      if (statusOf(e) >= 400) await store.write(original!);
      throw e;
    }
  });
}

/**
 * Locks the key with a new passkey. The server keeps the sealed copy (a backup for other devices)
 * and this browser keeps only that sealed copy, so no script can read the key without the visitor
 * approving the passkey. Signing in again then needs unlock() from a click. Call from a click.
 */
export function lockWithPasskey(o: PasskeyOptions): Promise<void> {
  return exclusive(o, async () => {
    const store = storeOf(o);
    const record = await store.read();
    if (record?.kind !== "seed") throw new KeyauthError("no-key");
    const { createPasskeyVault, openSeed } = await import("./passkey.js");
    const { vault, prf } = await createPasskeyVault(record.seed, o);
    // The readable copy goes only once the seal opens back to the same key and the server has it.
    if ((await openSeed(vault, prf, o)) !== record.seed) throw new KeyauthError("invalid-vault", "verify");
    await post(o, "vault", vault);
    await store.write({ kind: "locked", algorithm: record.algorithm, ...vault });
  });
}

/** Opens a locked key with its passkey and signs in; the key exists only in memory meanwhile. Call from a click. */
export function unlock<User = unknown>(o: ClientOptions = {}): Promise<User> {
  return exclusive(o, async () => {
    const record = await storeOf(o).read();
    if (record?.kind !== "locked") throw new KeyauthError("no-key");
    return login<User>(await heldKey(record, o), o);
  });
}

/**
 * On a new device: the visitor picks a passkey that locked their key elsewhere, the server hands
 * over the sealed copy, it opens here, and this browser keeps it locked too. Call from a click.
 */
export function restoreWithPasskey<User = unknown>(o: ClientOptions = {}): Promise<User> {
  return exclusive(o, async () => {
    const { pickPasskey, openSeed } = await import("./passkey.js");
    const { credentialId, prf } = await pickPasskey(o);
    const sealed = await post<{ iv: string; ciphertext: string }>(o, "vault/open", { credentialId });
    const { user, algorithm } = await loginAnyAlgorithm<User>(await openSeed(sealed, prf, o), o);
    await storeOf(o).write({ kind: "locked", algorithm, credentialId, ...sealed });
    return user;
  });
}

export { KeyauthError };
export { browserSeedStore, memorySeedStore, type SeedRecord, type SeedStore } from "./seed-store.js";
