import { beforeEach, describe, expect, test } from "bun:test";
import { ensureAccount, signIn, signOut, storedSeed } from "../src/client.js";
import { createChallenge, memoryStore, proveKey } from "../src/server.js";
import { seedToKeys } from "../src/index.js";
import { seedToWords } from "../src/recovery-phrase.js";

// A real in-process server built from the library's own server half: only HTTP is skipped.
function testServer() {
  const store = memoryStore<string>();
  const accounts = new Map<string, { extra: unknown }>();
  const calls: string[] = [];
  const fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = String(input);
    calls.push(path);
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    const reply = (status: number, data: unknown) => new Response(JSON.stringify(data), { status });
    if (path === "/api/auth/challenge") return reply(200, { nonce: await createChallenge(store) });
    if (path === "/api/auth/logout") return reply(200, { ok: true });
    const proof = await proveKey(store, body);
    if (!proof.ok) return reply(401, { error: proof.reason });
    if (path === "/api/auth/register") {
      if (accounts.has(proof.accountId)) return reply(409, { error: "taken" });
      const { publicKey: _p, nonce: _n, signature: _s, ...extra } = body;
      accounts.set(proof.accountId, { extra });
      return reply(201, { id: proof.accountId });
    }
    if (path === "/api/auth/login") return accounts.has(proof.accountId) ? reply(200, { id: proof.accountId }) : reply(404, { error: "no account" });
    return reply(404, {});
  };
  return { fetch: fetch as typeof globalThis.fetch, accounts, calls };
}

let storage: Storage;
beforeEach(() => {
  const m = new Map<string, string>();
  storage = { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => void m.set(k, v), removeItem: (k) => void m.delete(k) } as Storage;
});

describe("account on arrival", () => {
  test("the first visit creates an account with no form, and keeps its key in this browser", async () => {
    const server = testServer();
    const res = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage });
    expect(res.created).toBe(true);
    expect(server.accounts.has(res.user.id)).toBe(true);
    expect(storedSeed({ storage })).not.toBeNull();
  });

  test("a return visit signs into the same account instead of making another", async () => {
    const server = testServer();
    const first = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage });
    const again = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage });
    expect(again).toEqual({ created: false, user: first.user });
    expect(server.accounts.size).toBe(1);
  });

  test("a stored key the server no longer knows is registered again, keeping the same identity", async () => {
    const server = testServer();
    const first = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage });
    server.accounts.clear();
    const again = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage });
    expect(again).toEqual({ created: true, user: first.user });
  });

  test("extra registration fields (a bot check, a name) reach the server", async () => {
    const server = testServer();
    const res = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage, register: { nickname: "ada", captcha: "t" } });
    expect(server.accounts.get(res.user.id)?.extra).toEqual({ nickname: "ada", captcha: "t" });
  });

  test("a failed registration keeps nothing, so the next visit starts clean", async () => {
    const server = testServer();
    const failing = (async (input: RequestInfo | URL, init?: RequestInit) =>
      String(input).endsWith("/register") ? new Response(JSON.stringify({ error: "captcha failed" }), { status: 403 }) : server.fetch(input, init)) as typeof fetch;
    const err = await ensureAccount({ fetch: failing, storage }).catch((e) => e);
    expect(err.status).toBe(403);
    expect(err.message).toBe("captcha failed");
    expect(storedSeed({ storage })).toBeNull();
  });

  test("basePath points every call at the app's own routes", async () => {
    const server = testServer();
    const prefixed = ((input: RequestInfo | URL, init?: RequestInit) => server.fetch(String(input).replace("/auth/v2", "/api/auth"), init)) as typeof fetch;
    await ensureAccount({ fetch: prefixed, storage, basePath: "/auth/v2" });
    expect(server.accounts.size).toBe(1);
  });
});

describe("moving to another device", () => {
  test("the 24 words or the raw key sign in as the same account there", async () => {
    const server = testServer();
    const first = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage });
    const seed = storedSeed({ storage })!;
    await signOut({ fetch: server.fetch, storage });
    expect(storedSeed({ storage })).toBeNull();
    expect((await signIn<{ id: string }>((await seedToWords(seed)).join(" "), { fetch: server.fetch, storage })).id).toBe(first.user.id);
    expect((await signIn<{ id: string }>(seed, { fetch: server.fetch, storage })).id).toBe(first.user.id);
    expect(storedSeed({ storage })).toBe(seed);
  });

  test("signing in with an unknown key fails and stores nothing", async () => {
    const server = testServer();
    const { generateSeed } = await import("../src/index.js");
    const err = (await signIn(generateSeed(), { fetch: server.fetch, storage }).catch((e) => e)) as { status: number };
    expect(err.status).toBe(404);
    expect(storedSeed({ storage })).toBeNull();
  });

  test("ed25519 accounts work end to end when the app asks for them", async () => {
    const server = testServer();
    const res = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage, algorithm: "ed25519" });
    const { publicKey } = await seedToKeys(storedSeed({ storage })!, "ed25519");
    expect(publicKey.startsWith("ed25519:")).toBe(true);
    expect(res.created).toBe(true);
  });
});

describe("hardening", () => {
  test("two calls at once (two tabs, a double-run effect) make one account, not two", async () => {
    const server = testServer();
    const [a, b] = await Promise.all([ensureAccount<{ id: string }>({ fetch: server.fetch, storage }), ensureAccount<{ id: string }>({ fetch: server.fetch, storage })]);
    expect(server.accounts.size).toBe(1);
    expect(a.user.id).toBe(b.user.id);
  });

  test("storage that can't be written stops before any account is made", async () => {
    const server = testServer();
    const broken = { getItem: () => null, setItem: () => { throw new Error("QuotaExceededError"); }, removeItem: () => {} } as unknown as Storage;
    await expect(ensureAccount({ fetch: server.fetch, storage: broken })).rejects.toThrow();
    expect(server.accounts.size).toBe(0);
  });

  test("an empty stored value counts as no key", async () => {
    const server = testServer();
    storage.setItem("keyauth.seed", "");
    expect((await ensureAccount({ fetch: server.fetch, storage })).created).toBe(true);
  });

  test("the account's algorithm is remembered, so a later default doesn't fork a second account", async () => {
    const server = testServer();
    const first = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage, algorithm: "ed25519" });
    const again = await ensureAccount<{ id: string }>({ fetch: server.fetch, storage });
    expect(again).toEqual({ created: false, user: first.user });
    expect(server.accounts.size).toBe(1);
  });

  test("storageKey keeps the key under the app's own name", async () => {
    const server = testServer();
    await ensureAccount({ fetch: server.fetch, storage, storageKey: "myapp.seed" });
    expect(storage.getItem("myapp.seed")).not.toBeNull();
    expect(storedSeed({ storage, storageKey: "myapp.seed" })).toBe(storage.getItem("myapp.seed"));
  });
});
