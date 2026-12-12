// The browser half. ensureAccount() is the whole sign-up: call it when the page loads (or on a
// "Create account" click) and the visitor has an account, no form and no password.
import { SelfsealError } from "./errors.js";
import { accountId, ALGORITHMS, authMessage, DEFAULT_ALGORITHM, generateSeed, rotateMessage, seedToKeys, signMessage, type Algorithm } from "./keys.js";
import { browserSeedStore, type Held, type SeedRecord, type SeedStore } from "./seed-store.js";

export type ClientOptions = {
  /** Where the app mounted its routes (createSelfseal). Default "/api/auth". */
  basePath?: string;
  /** Must match the server's `app` (domain separation of signatures). Default "selfseal". */
  app?: string;
  /** Key type for accounts created here and for new keys from rotateKey. Default ml-dsa-65. */
  algorithm?: Algorithm;
  /** Where the key is kept. Default: browserSeedStore("selfseal.seed"), encrypted in IndexedDB. */
  store?: SeedStore;
  fetch?: typeof fetch;
};

export type PasskeyOptions = ClientOptions & { rpName: string; userName: string };

export type AccountState<User> = { state: "created" | "signed-in"; user: User } | { state: "locked"; user: null };

export class SelfsealHttpError extends Error {
  override name = "SelfsealHttpError";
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
  if (!res.ok) throw new SelfsealHttpError(typeof data?.error === "string" ? data.error : `HTTP ${res.status}`, res.status, data);
  return data as T;
}

const statusOf = (e: unknown) => (e instanceof SelfsealHttpError ? e.status : 0);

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

// One change at a time per store: across tabs with Web Locks, within a page by a queue. Only
// ensureAccount calls share a running call's outcome; anything else waits its turn and does its own work.
const queues = new Map<string, Promise<unknown>>();
const runningEnsure = new Map<string, Promise<unknown>>();
function exclusive<T>(o: ClientOptions, run: () => Promise<T>): Promise<T> {
  const name = storeOf(o).name;
  const locks = (globalThis.navigator as Navigator | undefined)?.locks;
  const p = (queues.get(name) ?? Promise.resolve()).catch(() => {}).then(() => (locks ? (locks.request(name, run) as Promise<T>) : run()));
  const tail = p.catch(() => {});
  queues.set(name, tail);
  void tail.then(() => queues.get(name) === tail && queues.delete(name));
  return p;
}
function shared<T>(o: ClientOptions, run: () => Promise<T>): Promise<T> {
  const name = storeOf(o).name;
  const running = runningEnsure.get(name);
  if (running) return running as Promise<T>;
  const p = exclusive(o, run).finally(() => runningEnsure.delete(name));
  runningEnsure.set(name, p);
  return p;
}

// How long a rotation reply may still be in flight: the challenge's life (5 min) and a margin.
const PENDING_MS = 6 * 60_000;
const refused = (e: unknown) => [400, 401, 403, 404, 409, 410, 415, 429].includes(statusOf(e));

/**
 * Settles a rotation whose answer never arrived. The new key signing in means the server took it.
 * "no-account" for it means not yet: given up only once no reply could still land.
 */
async function settle<User>(record: SeedRecord, o: ClientOptions): Promise<{ record: SeedRecord; user?: User }> {
  if (!record.next) return { record };
  const { next, ...before } = record;
  try {
    const user = await login<User>(next, o);
    const promoted: SeedRecord = { kind: "seed", seed: next.seed, algorithm: next.algorithm };
    await storeOf(o).write(promoted);
    return { record: promoted, user };
  } catch (e) {
    if (!(e instanceof SelfsealHttpError && e.message === "no-account")) throw e;
    if (Date.now() - next.at < PENDING_MS) return { record };
    await storeOf(o).write(before);
    return { record: before };
  }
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
 * A key replaced from another device throws SelfsealHttpError 410 "key-replaced".
 */
export function ensureAccount<User = unknown>(o: ClientOptions & { register?: Record<string, unknown> } = {}): Promise<AccountState<User>> {
  return shared(o, async () => {
    const live = await currentSession<User>(o);
    if (live !== null) return { state: "signed-in", user: live };

    const store = storeOf(o);
    let record = await store.read();

    if (record) {
      const settled = await settle<User>(record, o);
      if (settled.user !== undefined) return { state: "signed-in", user: settled.user };
      record = settled.record;
    }
    if (record?.kind === "locked") return { state: "locked", user: null };

    if (record) {
      try {
        return { state: "signed-in", user: await login<User>(record, o) };
      } catch (e) {
        // Only "no account for this key" signs up again: never 410 (replaced elsewhere) or a stray 404.
        if (!(e instanceof SelfsealHttpError && e.message === "no-account")) throw e;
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
  throw new SelfsealError("no-key"); // unreachable: the loop returns or throws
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

/**
 * Ends every session of this account, on every device, and keeps the key here (call ensureAccount
 * to come back). It helps with a stolen cookie or a shared computer; a device that still holds the
 * key signs straight back in, so for a lost device use a passkey lock, or rotateKey.
 */
export async function signOutEverywhere(o: ClientOptions = {}): Promise<void> {
  await post(o, "logout-all");
}

async function heldKey(record: SeedRecord | null, o: ClientOptions): Promise<Held> {
  if (!record) throw new SelfsealError("no-key");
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
    const read = await store.read();
    if (!read) throw new SelfsealError("no-key");
    const { record: original } = await settle(read, o); // a pending earlier rotation first
    if (original.next) throw new SelfsealError("rotation-pending");
    const current = await heldKey(original, o);
    const next = { seed: generateSeed(), algorithm: o.algorithm ?? DEFAULT_ALGORITHM, at: Date.now() };
    // Kept before sending, beside the record as it was (a locked key stays locked): if the answer
    // is lost, the next ensureAccount settles which key won.
    await store.write({ ...original, next });
    try {
      const proof = await signedChallenge(next, o);
      const user = await post<User>(o, "rotate", {
        ...proof,
        previousKey: (await seedToKeys(current.seed, current.algorithm)).publicKey,
        previousSignature: await signMessage(current.seed, rotateMessage(proof.nonce, await accountId(proof.publicKey), o.app), current.algorithm),
      });
      await store.write({ kind: "seed", seed: next.seed, algorithm: next.algorithm });
      return user;
    } catch (e) {
      // The server's own refusal means the old key stands, as it was stored. Anything else (no
      // reply, a 5xx after it committed) stays pending for the next ensureAccount to settle.
      if (refused(e)) await store.write(original);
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
    if (record?.kind !== "seed") throw new SelfsealError("no-key");
    if (record.next) throw new SelfsealError("rotation-pending");
    const { createPasskeyVault, openSeed } = await import("./passkey.js");
    const { vault, prf } = await createPasskeyVault(record.seed, o);
    // The readable copy goes only once the seal opens back to the same key and the server has it.
    if ((await openSeed(vault, prf, o)) !== record.seed) throw new SelfsealError("invalid-vault", "verify");
    await post(o, "vault", vault);
    await store.write({ kind: "locked", algorithm: record.algorithm, ...vault });
  });
}

/** Opens a locked key with its passkey and signs in; the key exists only in memory meanwhile. Call from a click. */
export function unlock<User = unknown>(o: ClientOptions = {}): Promise<User> {
  return exclusive(o, async () => {
    const record = await storeOf(o).read();
    if (record?.kind !== "locked") throw new SelfsealError("no-key");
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

export { SelfsealError };
export { browserSeedStore, memorySeedStore, type SeedRecord, type SeedStore } from "./seed-store.js";
