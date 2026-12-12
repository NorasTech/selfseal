import { describe, expect, test } from "bun:test";
import { ensureAccount, exportKey, hasAccount, SelfsealHttpError, rotateKey, signIn, signOut, signOutEverywhere, type SeedStore } from "../src/client.js";
import { accountId, generateSeed, seedToKeys } from "../src/index.js";
import { seedToWords } from "../src/recovery-phrase.js";
import { browser, site } from "./helpers.js";

const idOf = async (b: ReturnType<typeof browser>) => (await b.me())?.id;

describe("account on arrival", () => {
  test("the first visit creates an ml-dsa-65 account and keeps its key; a reload answers from the session", async () => {
    const b = browser();
    const res = await ensureAccount<{ id: string }>(b.client);
    expect(res.state).toBe("created");
    const rec = await b.seeds.read();
    expect(rec?.kind === "seed" && rec.algorithm).toBe("ml-dsa-65");
    const calls: string[] = [];
    const spy = { ...b.client, fetch: ((i: RequestInfo | URL, init?: RequestInit) => (calls.push(String(i)), b.fetch(i, init))) as typeof fetch };
    expect(await ensureAccount(spy)).toEqual({ state: "signed-in", user: res.user! });
    expect(calls).toEqual(["/api/auth/session"]); // nothing signed while the session lives
  });

  test("with the session gone, the stored key signs in to the same account", async () => {
    const s = site();
    const b = browser(s);
    const first = await ensureAccount<{ id: string }>(b.client);
    const fresh = { ...browser(s).client, store: b.seeds }; // same key, no cookie
    expect(await ensureAccount(fresh)).toEqual({ state: "signed-in", user: first.user! });
  });

  test("one-click: nothing happens until asked; hasAccount tells a returning visitor apart", async () => {
    const b = browser();
    expect(await hasAccount(b.client)).toBe(false);
    await ensureAccount(b.client);
    expect(await hasAccount(b.client)).toBe(true);
  });

  test("a failed sign-up keeps the key and retries with it, never making a second account", async () => {
    const s = site({ onRegister: ({ body }) => (body.captcha === "ok" ? undefined : Response.json({ error: "captcha" }, { status: 403 })) });
    const b = browser(s);
    const err = await ensureAccount({ ...b.client, register: { captcha: "no" } }).catch((e) => e);
    expect(err.status).toBe(403);
    const kept = await b.seeds.read();
    await ensureAccount({ ...b.client, register: { captcha: "ok" } });
    expect(await b.seeds.read()).toEqual(kept);
    expect(s.store.size().accounts).toBe(1);
  });

  test("two calls at once (two tabs, a double-run effect) make one account", async () => {
    const s = site();
    const b = browser(s);
    const [x, y] = await Promise.all([ensureAccount<{ id: string }>(b.client), ensureAccount<{ id: string }>(b.client)]);
    expect(x.user).toEqual(y.user);
    expect(s.store.size().accounts).toBe(1);
  });

  test("a store that can't keep a key stops before any account exists", async () => {
    const s = site();
    const broken: SeedStore = { name: "x", read: async () => null, write: async () => { throw new Error("QuotaExceededError"); }, clear: async () => {} };
    await expect(ensureAccount({ ...browser(s).client, store: broken })).rejects.toThrow("Quota");
    expect(s.store.size().accounts).toBe(0);
  });

  test("an ed25519 key from before this library keeps working (no algorithm means ed25519)", async () => {
    const b = browser();
    await ensureAccount({ ...b.client, algorithm: "ed25519" });
    const rec = await b.seeds.read();
    expect(rec?.kind === "seed" && rec.algorithm).toBe("ed25519");
    await signOut(b.client).catch(() => {});
  });
});

describe("moving between devices", () => {
  test("the 24 words or the raw key sign in on another device, whatever the algorithm", async () => {
    const s = site();
    const a = browser(s);
    for (const algorithm of ["ml-dsa-65", "ed25519"] as const) {
      const made = await ensureAccount<{ id: string }>({ ...a.client, algorithm });
      const key = await exportKey(a.client);
      const words = (await seedToWords(key)).join(" ");
      expect((await signIn<{ id: string }>(words, browser(s).client)).id).toBe(made.user!.id);
      expect((await signIn<{ id: string }>(key, browser(s).client)).id).toBe(made.user!.id);
      await signOut(a.client);
    }
  });

  test("an unknown key is refused and nothing is stored", async () => {
    const b = browser();
    const err = (await signIn(generateSeed(), b.client).catch((e) => e)) as SelfsealHttpError;
    expect(err.status).toBe(404);
    expect(await b.seeds.read()).toBeNull();
  });

  test("signing out everywhere ends other devices' sessions but keeps the key here", async () => {
    const s = site();
    const a = browser(s), b = browser(s);
    const made = await ensureAccount<{ id: string }>(a.client);
    await signIn(await exportKey(a.client), b.client);
    await signOutEverywhere(a.client);
    expect([await idOf(a), await idOf(b)]).toEqual([undefined, undefined]);
    expect(await a.seeds.read()).not.toBeNull();
    // The key is still here, so this device can come straight back.
    expect((await ensureAccount<{ id: string }>(a.client)).user!.id).toBe(made.user!.id);
  });

  test("signing out ends the session and forgets the key", async () => {
    const b = browser();
    await ensureAccount(b.client);
    await signOut(b.client);
    expect(await b.seeds.read()).toBeNull();
    expect(await idOf(b)).toBeUndefined();
  });
});

describe("key rotation", () => {
  test("the account keeps its id on a new key; the old key is dead on every device", async () => {
    const s = site();
    const a = browser(s);
    const { user } = await ensureAccount<{ id: string }>(a.client);
    const oldKey = await exportKey(a.client);
    const other = browser(s);
    await signIn(oldKey, other.client);

    expect((await rotateKey<{ id: string }>(a.client)).id).toBe(user!.id);
    const newKey = await exportKey(a.client);
    expect(newKey).not.toBe(oldKey);
    expect(await idOf(a)).toBe(user!.id);

    // The other device's session ended and its key is refused, not re-registered.
    const err = (await ensureAccount(other.client).catch((e) => e)) as SelfsealHttpError;
    expect([err.status, err.message]).toEqual([410, "key-replaced"]);
    expect(s.store.size().accounts).toBe(1);
  });

  test("an ed25519 account moves onto ml-dsa-65", async () => {
    const b = browser();
    await ensureAccount({ ...b.client, algorithm: "ed25519" });
    await rotateKey(b.client);
    const rec = await b.seeds.read();
    expect(rec?.kind === "seed" && rec.algorithm).toBe("ml-dsa-65");
  });

  test("a rotation whose answer was lost is settled on the next visit", async () => {
    const s = site();
    const b = browser(s);
    const { user } = await ensureAccount<{ id: string }>(b.client);
    const lossy = { ...b.client, fetch: (async (i: RequestInfo | URL, init?: RequestInit) => {
      const res = await b.fetch(i, init);
      if (String(i).endsWith("/rotate")) throw new TypeError("network"); // the server did it; the reply is lost
      return res;
    }) as typeof fetch };
    await expect(rotateKey(lossy)).rejects.toThrow("network");
    const pending = await b.seeds.read();
    expect(pending?.kind === "seed" && pending.next).toBeTruthy();

    const later = { ...browser(s).client, store: b.seeds }; // new page, no session
    expect(await ensureAccount(later)).toEqual({ state: "signed-in", user: user! });
    const settled = await b.seeds.read();
    expect(settled?.kind === "seed" && !settled.next && settled.seed).toBe(pending!.kind === "seed" ? pending!.next!.seed : "");
  });

  test("a server error after the rotation committed keeps the new key pending, not lost", async () => {
    const s = site();
    const b = browser(s);
    const { user } = await ensureAccount<{ id: string }>(b.client);
    const gateway = { ...b.client, fetch: (async (i: RequestInfo | URL, init?: RequestInit) => {
      const res = await b.fetch(i, init);
      return String(i).endsWith("/rotate") ? new Response("bad gateway", { status: 502 }) : res; // committed, reply replaced
    }) as typeof fetch };
    await expect(rotateKey(gateway)).rejects.toThrow();
    const later = { ...browser(s).client, store: b.seeds };
    expect(await ensureAccount(later)).toEqual({ state: "signed-in", user: user! });
  });

  test("a pending rotation is not dropped while it may still land, nor overwritten by another rotation", async () => {
    const s = site();
    const b = browser(s);
    await ensureAccount(b.client);
    const old = await b.seeds.read();
    const next = { seed: generateSeed(), algorithm: "ml-dsa-65" as const, at: Date.now() };
    await b.seeds.write({ ...old!, next });
    const fresh = { ...browser(s).client, store: b.seeds };
    expect((await ensureAccount(fresh)).state).toBe("signed-in"); // the old key still works meanwhile
    expect((await b.seeds.read())?.next).toEqual(next);
    expect(((await rotateKey(fresh).catch((e) => e)) as { code: string }).code).toBe("rotation-pending");
    expect((await b.seeds.read())?.next).toEqual(next);
  });

  test("a pending rotation older than a challenge's life that never landed is dropped", async () => {
    const s = site();
    const b = browser(s);
    await ensureAccount(b.client);
    const old = await b.seeds.read();
    await b.seeds.write({ ...old!, next: { seed: generateSeed(), algorithm: "ml-dsa-65", at: Date.now() - 7 * 60_000 } });
    await ensureAccount({ ...browser(s).client, store: b.seeds });
    expect(await b.seeds.read()).toEqual(old);
  });

  test("an operation started while another runs does its own work, not the other's", async () => {
    const s = site();
    const b = browser(s);
    await ensureAccount(b.client);
    const before = await exportKey(b.client);
    const fresh = { ...browser(s).client, store: b.seeds };
    const [state, rotated] = await Promise.all([ensureAccount<{ id: string }>(fresh), rotateKey<{ id: string }>(fresh)]);
    expect(state.state).toBe("signed-in");
    expect(rotated.id).toBe(state.user!.id);
    expect(await exportKey(b.client)).not.toBe(before);
  });

  test("a refused rotation leaves the old key in place", async () => {
    const b = browser();
    await ensureAccount(b.client);
    const before = await exportKey(b.client);
    const refusing = { ...b.client, fetch: (async (i: RequestInfo | URL, init?: RequestInit) =>
      String(i).endsWith("/rotate") ? Response.json({ error: "rate-limited" }, { status: 429 }) : b.fetch(i, init)) as typeof fetch };
    await expect(rotateKey(refusing)).rejects.toThrow("rate-limited");
    expect(await b.seeds.read()).toEqual({ kind: "seed", seed: before, algorithm: "ml-dsa-65" });
  });

  test("the stored key is the account's key", async () => {
    const b = browser();
    await ensureAccount(b.client);
    const { publicKey } = await seedToKeys(await exportKey(b.client));
    const acc = await b.auth.account(new Request("http://site.test/", { headers: { cookie: b.cookie() } }));
    expect(acc?.accountId).toBe(await accountId(publicKey));
  });
});

describe("locked keys", () => {
  test("a pending rotation beside a locked key: a lost reply settles to the new key, a refused one keeps the lock", async () => {
    const locked = { kind: "locked" as const, algorithm: "ml-dsa-65" as const, credentialId: "Y3JlZA", iv: "aXY", ciphertext: "Y3Q" };
    const s = site();
    // The server took the new key (it has an account): settles to it.
    const won = browser(s);
    await ensureAccount(won.client);
    const newKey = await exportKey(won.client);
    const later = browser(s);
    await later.seeds.write({ ...locked, next: { seed: newKey, algorithm: "ml-dsa-65", at: Date.now() } });
    expect((await ensureAccount(later.client)).state).toBe("signed-in");
    expect(await later.seeds.read()).toEqual({ kind: "seed", seed: newKey, algorithm: "ml-dsa-65" });
    // The server never took it (404): the locked record comes back exactly, still locked.
    const lost = browser(s);
    await lost.seeds.write({ ...locked, next: { seed: generateSeed(), algorithm: "ml-dsa-65", at: 0 } });
    expect(await ensureAccount(lost.client)).toEqual({ state: "locked", user: null });
    expect(await lost.seeds.read()).toEqual(locked);
  });

  test("a passkey-locked key is never opened on page load: the state is locked", async () => {
    const b = browser();
    await b.seeds.write({ kind: "locked", algorithm: "ml-dsa-65", credentialId: "Y3JlZA", iv: "aXY", ciphertext: "Y3Q" });
    expect(await ensureAccount(b.client)).toEqual({ state: "locked", user: null });
  });
});
