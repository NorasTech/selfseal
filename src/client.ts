// The browser half. ensureAccount() is the whole sign-up: call it when the page loads and the
// visitor has an account, no form and no password. The seed stays in this browser.
import { KeyauthError } from "./errors.js";
import { authMessage, DEFAULT_ALGORITHM, generateSeed, seedToKeys, signMessage, type Algorithm } from "./keys.js";

export type ClientOptions = {
  /** Where the app mounted its routes: POST {basePath}/challenge, /register, /login, /logout. Default "/api/auth". */
  basePath?: string;
  /** Must match the server's `app` (domain separation of signatures). Default "keyauth". */
  app?: string;
  algorithm?: Algorithm;
  /** Default: window.localStorage. */
  storage?: Pick<Storage, "getItem" | "setItem" | "removeItem">;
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

const SEED_KEY = "keyauth.seed";
const storageOf = (o: ClientOptions) => o.storage ?? globalThis.localStorage;

async function post<T>(o: ClientOptions, route: string, body?: unknown): Promise<T> {
  const res = await (o.fetch ?? globalThis.fetch)(`${o.basePath ?? "/api/auth"}/${route}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new KeyauthHttpError(typeof data?.error === "string" ? data.error : `HTTP ${res.status}`, res.status, data);
  return data as T;
}

async function signedChallenge(seed: string, o: ClientOptions) {
  const algorithm = o.algorithm ?? DEFAULT_ALGORITHM;
  const { publicKey } = await seedToKeys(seed, algorithm);
  const { nonce } = await post<{ nonce: string }>(o, "challenge");
  return { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, o.app), algorithm) };
}

export const storedSeed = (o: Pick<ClientOptions, "storage"> = {}): string | null => storageOf(o).getItem(SEED_KEY);

/**
 * Signs this browser in, creating the account on the first visit. `register` adds fields to the
 * sign-up body (a bot-check token, a name). A seed the server no longer knows is registered again
 * under the same key. The seed is stored only after the server accepted it.
 */
export async function ensureAccount<User = unknown>(o: ClientOptions & { register?: Record<string, unknown> } = {}): Promise<{ created: boolean; user: User }> {
  const existing = storedSeed(o);
  if (existing) {
    try {
      return { created: false, user: await post<User>(o, "login", await signedChallenge(existing, o)) };
    } catch (e) {
      if (!(e instanceof KeyauthHttpError && e.status === 404)) throw e;
    }
  }
  const seed = existing ?? generateSeed();
  const user = await post<User>(o, "register", { ...o.register, ...(await signedChallenge(seed, o)) });
  storageOf(o).setItem(SEED_KEY, seed);
  return { created: true, user };
}

/** Signs in with a seed from another device: the key itself or its 24 words. */
export async function signIn<User = unknown>(input: string, o: ClientOptions = {}): Promise<User> {
  // The wordlist loads only when words were entered; a key has no spaces.
  const seed = /\s/.test(input.trim()) ? await (await import("./recovery-phrase.js")).wordsToSeed(input) : input.trim();
  const user = await post<User>(o, "login", await signedChallenge(seed, o));
  storageOf(o).setItem(SEED_KEY, seed);
  return user;
}

/** Ends the session and forgets the seed in this browser. Without a backup, the account is gone for this device. */
export async function signOut(o: ClientOptions = {}): Promise<void> {
  await post(o, "logout");
  storageOf(o).removeItem(SEED_KEY);
}

export { KeyauthError };
