// The server half: one-time challenges, proof of key, sessions and passkey vaults, over storage
// you provide (three small async interfaces; any database fits). Isomorphic WebCrypto, no node: imports.
import { randomToken, sha256 } from "./base64.js";
import { SelfsealError } from "./errors.js";
import { accountId, authMessage, canonicalPublicKey, rotateMessage, verifySignature } from "./keys.js";

export type UserId = string | number;
type Clock = { now?: () => number };

export interface ChallengeStore {
  /** Save a nonce; also a good moment to delete rows whose expiresAt is before `now`. */
  saveChallenge(nonce: string, expiresAt: number, now: number): Promise<void>;
  /** Delete the nonce and return its expiresAt, atomically (one winner under concurrency), or null if absent. */
  takeChallenge(nonce: string): Promise<number | null>;
}

export interface SessionStore<U extends UserId = UserId> {
  /** Also a good moment to delete sessions whose expiresAt is not after `now`. */
  saveSession(tokenHash: string, userId: U, expiresAt: number, now: number): Promise<void>;
  /** The user of an unexpired session (expiresAt > now), or null. */
  findSession(tokenHash: string, now: number): Promise<U | null>;
  deleteSession(tokenHash: string): Promise<void>;
  /** Delete every session of `userId` (sign out everywhere). */
  deleteSessions(userId: U): Promise<void>;
}

export type VaultBlob = { credentialId: string; iv: string; ciphertext: string };

export interface VaultStore<U extends UserId = UserId> {
  vaultOwner(credentialId: string): Promise<U | null>;
  /** Insert, or replace iv and ciphertext of the same credential only if `userId` already owns it. */
  saveVault(vault: VaultBlob, userId: U, now: number): Promise<void>;
  vault(credentialId: string): Promise<{ iv: string; ciphertext: string } | null>;
}

/** An account as the ready-made routes keep it. `id` is yours to reference; `accountId` names the key. */
export type Account = { id: string; accountId: string; publicKey: string; createdAt: number };

export interface AccountStore {
  /** Insert unless the accountId exists; true when inserted. Must be atomic (UNIQUE + ON CONFLICT DO NOTHING). */
  createAccount(account: Account): Promise<boolean>;
  findAccount(accountId: string): Promise<Account | null>;
  accountById(id: string): Promise<Account | null>;
  /**
   * In one transaction: move account `id` from key `from` to `to`, record `from` as retired, delete
   * the account's sessions and passkey vaults (they seal the old seed). False, changing nothing,
   * if the account no longer has key `from`, or `to` belongs to an account or was retired.
   */
  rotateKey(id: string, from: string, to: { accountId: string; publicKey: string }): Promise<boolean>;
  /** True for an account id that was rotated away from: it must not sign in or sign up again. */
  isRetired(accountId: string): Promise<boolean>;
}

const CHALLENGE_TTL_MS = 5 * 60_000;
const SESSION_TTL_MS = 365 * 24 * 3_600_000;

export async function createChallenge(store: ChallengeStore, { now = Date.now, ttlMs = CHALLENGE_TTL_MS }: Clock & { ttlMs?: number } = {}): Promise<string> {
  const nonce = randomToken(24);
  const t = now();
  await store.saveChallenge(nonce, t + ttlMs, t);
  return nonce;
}

export type Proof = { ok: true; publicKey: string; accountId: string } | { ok: false; reason: "bad-request" | "expired" | "invalid-signature" };

/**
 * Checks a sign-in or sign-up body ({ publicKey, nonce, signature }): the nonce is one this server
 * issued and has not seen used, and the signature over it is valid. The nonce is spent either way.
 * Registering and signing in are the same proof; what the app does with the account id differs.
 */
export async function proveKey(store: ChallengeStore, body: unknown, { now = Date.now, app }: Clock & { app?: string } = {}): Promise<Proof> {
  const b = body as Record<string, unknown> | null;
  if (!b || typeof b.publicKey !== "string" || typeof b.nonce !== "string" || typeof b.signature !== "string") return { ok: false, reason: "bad-request" };
  const expiresAt = await store.takeChallenge(b.nonce);
  if (expiresAt === null || expiresAt < now()) return { ok: false, reason: "expired" };
  if (!(await verifySignature(b.publicKey, authMessage(b.nonce, app), b.signature))) return { ok: false, reason: "invalid-signature" };
  // Store this form, not the client's string: one key, one spelling.
  return { ok: true, publicKey: canonicalPublicKey(b.publicKey), accountId: await accountId(b.publicKey) };
}

export type RotationProof =
  | { ok: true; previous: { publicKey: string; accountId: string }; next: { publicKey: string; accountId: string } }
  | { ok: false; reason: "bad-request" | "expired" | "invalid-signature" };

/**
 * Checks a key change ({ publicKey, nonce, signature, previousKey, previousSignature }): the new key
 * proves itself as at sign-in, and the current key signs rotateMessage(nonce, new account id), so
 * neither a stolen session nor the new key alone can move an account.
 */
export async function proveRotation(store: ChallengeStore, body: unknown, opts: Clock & { app?: string } = {}): Promise<RotationProof> {
  const b = body as Record<string, unknown> | null;
  if (!b || typeof b.previousKey !== "string" || typeof b.previousSignature !== "string") return { ok: false, reason: "bad-request" };
  const next = await proveKey(store, b, opts);
  if (!next.ok) return next;
  const message = rotateMessage(b.nonce as string, next.accountId, opts.app);
  if (!(await verifySignature(b.previousKey, message, b.previousSignature))) return { ok: false, reason: "invalid-signature" };
  return {
    ok: true,
    previous: { publicKey: canonicalPublicKey(b.previousKey), accountId: await accountId(b.previousKey) },
    next: { publicKey: next.publicKey, accountId: next.accountId },
  };
}

/** The token goes to the client (cookie or bearer); the store keeps only its SHA-256. */
export async function createSession<U extends UserId>(
  store: SessionStore<U>,
  userId: U,
  { now = Date.now, ttlMs = SESSION_TTL_MS }: Clock & { ttlMs?: number } = {},
): Promise<{ token: string; expiresAt: number }> {
  const token = randomToken(32);
  const expiresAt = now() + ttlMs;
  await store.saveSession(await sha256(token), userId, expiresAt, now());
  return { token, expiresAt };
}

export async function sessionUser<U extends UserId>(store: SessionStore<U>, token: string, { now = Date.now }: Clock = {}): Promise<U | null> {
  return store.findSession(await sha256(token), now());
}

export async function endSession(store: SessionStore, token: string): Promise<void> {
  await store.deleteSession(await sha256(token));
}

/**
 * Ends every session of an account. Sessions are not devices: a device that still holds the key
 * signs straight back in. For a lost or leaked key use rotateKey, or lock the key with a passkey.
 */
export async function endAllSessions<U extends UserId>(store: SessionStore<U>, userId: U): Promise<void> {
  await store.deleteSessions(userId);
}

const B64URL = /^[A-Za-z0-9_-]+$/;
const LIMITS = { credentialId: 1024, iv: 32, ciphertext: 512 } as const;

/** Validates a passkey vault posted by the client; throws SelfsealError "invalid-vault" with the field as detail. */
export function checkVaultBlob(input: unknown): VaultBlob {
  const b = (input ?? {}) as Record<string, unknown>;
  for (const [field, max] of Object.entries(LIMITS)) {
    const v = b[field];
    if (typeof v !== "string" || !B64URL.test(v) || v.length > max) throw new SelfsealError("invalid-vault", field);
  }
  return { credentialId: b.credentialId as string, iv: b.iv as string, ciphertext: b.ciphertext as string };
}

/** Saves the signed-in user's vault. A passkey bound to another account is never taken over. */
export async function putVault<U extends UserId>(store: VaultStore<U>, userId: U, input: unknown, { now = Date.now }: Clock = {}): Promise<void> {
  const vault = checkVaultBlob(input);
  const owner = await store.vaultOwner(vault.credentialId);
  if (owner !== null && owner !== userId) throw new SelfsealError("vault-owned");
  await store.saveVault(vault, userId, now());
}

/** In-memory stores for tests, demos and local development. Data is lost on restart; use your database in production. */
export function memoryStore<U extends UserId = UserId>() {
  const challenges = new Map<string, number>();
  const sessions = new Map<string, { userId: U; expiresAt: number }>();
  const vaults = new Map<string, { userId: U; iv: string; ciphertext: string }>();
  const accounts = new Map<string, Account>();
  const retired = new Set<string>();
  return {
    async rotateKey(id: string, from: string, to: { accountId: string; publicKey: string }) {
      const a = accounts.get(from);
      if (!a || a.id !== id || accounts.has(to.accountId) || retired.has(to.accountId)) return false;
      accounts.delete(from);
      accounts.set(to.accountId, { ...a, ...to });
      retired.add(from);
      for (const [h, s] of sessions) if (s.userId === (id as unknown as U)) sessions.delete(h);
      for (const [c, v] of vaults) if (v.userId === (id as unknown as U)) vaults.delete(c);
      return true;
    },
    async isRetired(accountId: string) {
      return retired.has(accountId);
    },
    async createAccount(a: Account) {
      if (accounts.has(a.accountId)) return false;
      accounts.set(a.accountId, { ...a });
      return true;
    },
    async findAccount(accountId: string) {
      const a = accounts.get(accountId);
      return a ? { ...a } : null;
    },
    async accountById(id: string) {
      for (const a of accounts.values()) if (a.id === id) return { ...a };
      return null;
    },
    async saveChallenge(nonce: string, expiresAt: number, now: number) {
      for (const [n, e] of challenges) if (e < now) challenges.delete(n);
      challenges.set(nonce, expiresAt);
    },
    async takeChallenge(nonce: string) {
      const e = challenges.get(nonce);
      challenges.delete(nonce);
      return e ?? null;
    },
    async saveSession(tokenHash: string, userId: U, expiresAt: number, now: number) {
      for (const [h, x] of sessions) if (x.expiresAt <= now) sessions.delete(h);
      sessions.set(tokenHash, { userId, expiresAt });
    },
    async findSession(tokenHash: string, now: number) {
      const s = sessions.get(tokenHash);
      return s && s.expiresAt > now ? s.userId : null;
    },
    async deleteSession(tokenHash: string) {
      sessions.delete(tokenHash);
    },
    async deleteSessions(userId: U) {
      for (const [h, s] of sessions) if (s.userId === userId) sessions.delete(h);
    },
    async vaultOwner(credentialId: string) {
      return vaults.get(credentialId)?.userId ?? null;
    },
    async saveVault({ credentialId, iv, ciphertext }: VaultBlob, userId: U) {
      const owner = vaults.get(credentialId)?.userId;
      if (owner !== undefined && owner !== userId) return;
      vaults.set(credentialId, { userId, iv, ciphertext });
    },
    async vault(credentialId: string) {
      const v = vaults.get(credentialId);
      return v ? { iv: v.iv, ciphertext: v.ciphertext } : null;
    },
    size: () => ({ challenges: challenges.size, sessions: sessions.size, vaults: vaults.size, accounts: accounts.size }),
    dump: () => ({ sessions: [...sessions.keys()] }),
  } satisfies ChallengeStore & SessionStore<U> & VaultStore<U> & AccountStore & Record<string, unknown>;
}
