// The browser half. ensureAccount() is the whole sign-up: call it when the page loads and the
// visitor has an account, no form and no password. The seed stays in this browser.
import { KeyauthError } from "./errors.js";
import { ALGORITHMS, authMessage, DEFAULT_ALGORITHM, generateSeed, seedToKeys, signMessage, type Algorithm } from "./keys.js";

export type ClientOptions = {
  /** Where the app mounted its routes: POST {basePath}/challenge, /register, /login, /logout. Default "/api/auth". */
  basePath?: string;
  /** Must match the server's `app` (domain separation of signatures). Default "keyauth". */
  app?: string;
  /** Key type for accounts created here. An existing account keeps the type it was made with. */
  algorithm?: Algorithm;
  /** Default: window.localStorage. */
  storage?: Pick<Storage, "getItem" | "setItem" | "removeItem">;
  /** Where the seed is kept; the algorithm sits next to it under `${storageKey}.algorithm`. Default "keyauth.seed". */
  storageKey?: string;
  fetch?: typeof fetch;
};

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

const storageOf = (o: ClientOptions) => o.storage ?? globalThis.localStorage;
const keyOf = (o: ClientOptions) => o.storageKey ?? "keyauth.seed";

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

async function signedChallenge(seed: string, algorithm: Algorithm, o: ClientOptions) {
  const { publicKey } = await seedToKeys(seed, algorithm);
  const { nonce } = await post<{ nonce: string }>(o, "challenge");
  return { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, o.app), algorithm) };
}

/** The seed in this browser, to show or back up; null when there is none. */
export const storedSeed = (o: Pick<ClientOptions, "storage" | "storageKey"> = {}): string | null => storageOf(o).getItem(keyOf(o)) || null;

// A seed with no recorded algorithm predates this library (an app's own ed25519 key, adopted via storageKey).
const storedAlgorithm = (o: ClientOptions): Algorithm => {
  const a = storageOf(o).getItem(`${keyOf(o)}.algorithm`);
  return (ALGORITHMS as readonly string[]).includes(a ?? "") ? (a as Algorithm) : "ed25519";
};

function store(o: ClientOptions, seed: string, algorithm: Algorithm) {
  // Algorithm first: readers treat the seed as the sign that an account exists.
  storageOf(o).setItem(`${keyOf(o)}.algorithm`, algorithm);
  storageOf(o).setItem(keyOf(o), seed);
}

// Fail before an account exists if the seed could not be kept (quota, private mode, sandboxed frame).
function assertWritable(o: ClientOptions) {
  const probe = `${keyOf(o)}.probe`;
  storageOf(o).setItem(probe, "1");
  storageOf(o).removeItem(probe);
}

// One sign-up at a time per storage key: across tabs with Web Locks, within a page by sharing the promise.
const inFlight = new Map<string, Promise<unknown>>();
function exclusive<T>(o: ClientOptions, run: () => Promise<T>): Promise<T> {
  const name = keyOf(o);
  const pending = inFlight.get(name);
  if (pending) return pending as Promise<T>;
  const locks = (globalThis.navigator as Navigator | undefined)?.locks;
  const p = (locks ? (locks.request(name, run) as Promise<T>) : run()).finally(() => inFlight.delete(name));
  inFlight.set(name, p);
  return p;
}

/**
 * Signs this browser in, creating the account on the first visit. `register` adds fields to the
 * sign-up body (a bot-check token, a name). A seed the server no longer knows is registered again
 * under the same key. The seed is stored only after the server accepted it. Concurrent calls,
 * in this page or other tabs, share one outcome.
 */
export function ensureAccount<User = unknown>(o: ClientOptions & { register?: Record<string, unknown> } = {}): Promise<{ created: boolean; user: User }> {
  return exclusive(o, async () => {
    const existing = storedSeed(o);
    const algorithm = existing ? storedAlgorithm(o) : (o.algorithm ?? DEFAULT_ALGORITHM);
    if (existing) {
      try {
        return { created: false, user: await post<User>(o, "login", await signedChallenge(existing, algorithm, o)) };
      } catch (e) {
        if (!(e instanceof KeyauthHttpError && e.status === 404)) throw e;
      }
    }
    assertWritable(o);
    const seed = existing ?? generateSeed();
    const user = await post<User>(o, "register", { ...o.register, ...(await signedChallenge(seed, algorithm, o)) });
    store(o, seed, algorithm);
    return { created: true, user };
  });
}

/**
 * Signs in with a seed from another device: the key itself or its 24 words. It replaces the seed
 * this browser holds (often an account ensureAccount made on arrival): offer a backup of
 * storedSeed() first if that account matters.
 */
export async function signIn<User = unknown>(input: string, o: ClientOptions = {}): Promise<User> {
  // The wordlist loads only when words were entered; a key has no spaces.
  const seed = /\s/.test(input.trim()) ? await (await import("./recovery-phrase.js")).wordsToSeed(input) : input.trim();
  const algorithm = o.algorithm ?? DEFAULT_ALGORITHM;
  return exclusive(o, async () => {
    assertWritable(o);
    const user = await post<User>(o, "login", await signedChallenge(seed, algorithm, o));
    store(o, seed, algorithm);
    return user;
  });
}

/** Ends the session and forgets the seed in this browser. Without a backup, the account is gone for this device. */
export async function signOut(o: ClientOptions = {}): Promise<void> {
  await post(o, "logout");
  storageOf(o).removeItem(keyOf(o));
  storageOf(o).removeItem(`${keyOf(o)}.algorithm`);
}

export { KeyauthError };
