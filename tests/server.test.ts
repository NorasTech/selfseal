import { describe, expect, test } from "bun:test";
import { authMessage, generateSeed, seedToKeys, signMessage, accountId } from "../src/index.js";
import { checkVaultBlob, createChallenge, createSession, endSession, memoryStore, proveKey, putVault, sessionUser } from "../src/server.js";

const clock = (start = 1_000_000) => {
  let t = start;
  return Object.assign(() => t, { advance: (ms: number) => (t += ms) });
};

async function proof(store: ReturnType<typeof memoryStore>, opts: { app?: string; algorithm?: "ml-dsa-65" | "ed25519" } = {}) {
  const seed = generateSeed();
  const { publicKey } = await seedToKeys(seed, opts.algorithm);
  const nonce = await createChallenge(store);
  return { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, opts.app), opts.algorithm) };
}

describe("challenges and proof of key", () => {
  test("a fresh signed challenge proves the key and names the account", async () => {
    const store = memoryStore();
    const body = await proof(store);
    const res = await proveKey(store, body);
    expect(res).toEqual({ ok: true, publicKey: body.publicKey, accountId: await accountId(body.publicKey) });
  });

  test("ed25519 accounts prove the same way", async () => {
    const store = memoryStore();
    expect((await proveKey(store, await proof(store, { algorithm: "ed25519" }))).ok).toBe(true);
  });

  test("a challenge works once: replaying the same proof fails", async () => {
    const store = memoryStore();
    const body = await proof(store);
    expect((await proveKey(store, body)).ok).toBe(true);
    expect(await proveKey(store, body)).toEqual({ ok: false, reason: "expired" });
  });

  test("an expired challenge fails even with a good signature", async () => {
    const store = memoryStore();
    const now = clock();
    const seed = generateSeed();
    const { publicKey } = await seedToKeys(seed);
    const nonce = await createChallenge(store, { now });
    const signature = await signMessage(seed, authMessage(nonce));
    now.advance(5 * 60_000 + 1);
    expect(await proveKey(store, { publicKey, nonce, signature }, { now })).toEqual({ ok: false, reason: "expired" });
  });

  test("a signature for another app is refused", async () => {
    const store = memoryStore();
    expect(await proveKey(store, await proof(store, { app: "other" }), { app: "mine" })).toEqual({ ok: false, reason: "invalid-signature" });
  });

  test("a tampered signature burns the challenge", async () => {
    const store = memoryStore();
    const body = await proof(store);
    const bad = { ...body, signature: body.signature.slice(0, -4) + "AAAA" };
    expect(await proveKey(store, bad)).toEqual({ ok: false, reason: "invalid-signature" });
    expect(await proveKey(store, body)).toEqual({ ok: false, reason: "expired" });
  });

  test("a malformed body is a bad request, not a crash", async () => {
    const store = memoryStore();
    expect(await proveKey(store, null)).toEqual({ ok: false, reason: "bad-request" });
    expect(await proveKey(store, { publicKey: 1, nonce: "x", signature: "y" })).toEqual({ ok: false, reason: "bad-request" });
  });

  test("expired challenges are pruned when new ones are made", async () => {
    const store = memoryStore();
    const now = clock();
    await createChallenge(store, { now });
    now.advance(10 * 60_000);
    await createChallenge(store, { now });
    expect(store.size().challenges).toBe(1);
  });
});

describe("sessions", () => {
  test("a session token finds its user until it expires", async () => {
    const store = memoryStore<string>();
    const now = clock();
    const { token, expiresAt } = await createSession(store, "u1", { now, ttlMs: 1000 });
    expect(expiresAt).toBe(now() + 1000);
    expect(await sessionUser(store, token, { now })).toBe("u1");
    now.advance(1001);
    expect(await sessionUser(store, token, { now })).toBeNull();
  });

  test("the store only ever sees a hash of the token", async () => {
    const store = memoryStore<string>();
    const { token } = await createSession(store, "u1");
    expect(store.dump().sessions.some((k) => k.includes(token))).toBe(false);
  });

  test("ending a session forgets it; an unknown token finds no one", async () => {
    const store = memoryStore<string>();
    const { token } = await createSession(store, "u1");
    await endSession(store, token);
    expect(await sessionUser(store, token)).toBeNull();
    expect(await sessionUser(store, "nope")).toBeNull();
  });

  test("tokens are long and unique", async () => {
    const store = memoryStore<string>();
    const a = await createSession(store, "u1");
    const b = await createSession(store, "u1");
    expect(a.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a.token).not.toBe(b.token);
  });
});

describe("vaults", () => {
  const blob = { credentialId: "Y3JlZC0x", iv: "aXYtMTIzNDU2Nzg5MA", ciphertext: "Y2lwaGVydGV4dA" };

  test("a stored vault is returned by its passkey credential id", async () => {
    const store = memoryStore<string>();
    await putVault(store, "u1", blob);
    expect(await store.vault(blob.credentialId)).toEqual({ iv: blob.iv, ciphertext: blob.ciphertext });
  });

  test("a credential already bound to another account cannot be taken over", async () => {
    const store = memoryStore<string>();
    await putVault(store, "u1", blob);
    const err = await putVault(store, "u2", blob).catch((e) => e);
    expect(err.code).toBe("vault-owned");
    await putVault(store, "u1", { ...blob, ciphertext: "bmV3" });
    expect((await store.vault(blob.credentialId))?.ciphertext).toBe("bmV3");
  });

  test("rejects malformed or oversized fields", () => {
    expect(() => checkVaultBlob({ ...blob, iv: "not base64url!" })).toThrow(expect.objectContaining({ code: "invalid-vault", detail: "iv" }));
    expect(() => checkVaultBlob({ ...blob, ciphertext: "a".repeat(2000) })).toThrow(expect.objectContaining({ code: "invalid-vault" }));
    expect(() => checkVaultBlob(null)).toThrow(expect.objectContaining({ code: "invalid-vault" }));
  });
});

describe("vault crypto", () => {
  test("a sealed seed opens only with the same PRF output, and fits the server's limits", async () => {
    const { sealSeed, openSeed } = await import("../src/passkey.js");
    const seed = generateSeed();
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const vault = await sealSeed(seed, prf);
    expect(await openSeed(vault, prf)).toBe(seed);
    await expect(openSeed(vault, crypto.getRandomValues(new Uint8Array(32)))).rejects.toThrow();
    expect(() => checkVaultBlob({ credentialId: "Y3JlZA", ...vault })).not.toThrow();
  });

  test("vaults sealed for one app don't open for another", async () => {
    const { sealSeed, openSeed } = await import("../src/passkey.js");
    const prf = crypto.getRandomValues(new Uint8Array(32));
    const vault = await sealSeed(generateSeed(), prf, { app: "a" });
    await expect(openSeed(vault, prf, { app: "b" })).rejects.toThrow();
  });
});

describe("canonical keys", () => {
  test("proveKey hands back the canonical tagged key, whatever spelling the client sent", async () => {
    const store = memoryStore();
    const seed = generateSeed();
    const { publicKey } = await seedToKeys(seed, "ed25519");
    const bare = publicKey.slice("ed25519:".length);
    const nonce = await createChallenge(store);
    const res = await proveKey(store, { publicKey: bare, nonce, signature: await signMessage(seed, authMessage(nonce), "ed25519") });
    expect(res.ok && res.publicKey).toBe(publicKey);
  });
});
