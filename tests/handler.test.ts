import { describe, expect, test } from "bun:test";
import { ensureAccount, exportKey, signIn, signOut } from "../src/client.js";
import { createSelfseal, memoryLimiter } from "../src/handler.js";
import { accountId, authMessage, generateSeed, rotateMessage, seedToKeys, signMessage } from "../src/index.js";
import { memoryStore } from "../src/server.js";
import { browser, kauth, ORIGIN, post, site } from "./helpers.js";

async function proofBody(auth: ReturnType<typeof createSelfseal>, extra: Record<string, unknown> = {}) {
  const seed = generateSeed();
  const { publicKey } = await seedToKeys(seed);
  const { nonce } = await (await auth.handle(post("challenge", {}))).json();
  return { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, "t")), ...extra };
}

describe("routes end to end with the client", () => {
  test("the first visit creates an account and a session cookie; the next visit signs into it", async () => {
    const b = browser();
    const first = await ensureAccount<{ id: string }>(b.client);
    expect(first.state).toBe("created");
    expect((await b.me())?.id).toBe(first.user!.id);
    const again = await ensureAccount<{ id: string }>(b.client);
    expect(again).toEqual({ state: "signed-in", user: first.user! });
  });

  test("signing out ends the session and clears the cookie", async () => {
    const b = browser();
    await ensureAccount(b.client);
    await signOut(b.client);
    expect(b.cookie()).toBe("");
    expect(await b.me()).toBeNull();
  });

  test("the response is the app's view of the account", async () => {
    const b = browser({ view: (a) => ({ id: a.id, short: a.accountId.slice(0, 4) }) });
    const { user } = await ensureAccount<{ short: string }>(b.client);
    expect(user!.short).toHaveLength(4);
  });

  test("onRegister sees the extra fields and can refuse before any account exists", async () => {
    const seen: unknown[] = [];
    const b = browser({
      onRegister: ({ body }) => {
        seen.push(body.captcha);
        if (body.captcha !== "ok") return Response.json({ error: "captcha" }, { status: 403 });
      },
    });
    const err = await ensureAccount({ ...b.client, register: { captcha: "bad" } }).catch((e) => e);
    expect(err.status).toBe(403);
    expect(b.store.size().accounts).toBe(0);
    await ensureAccount({ ...b.client, register: { captcha: "ok" } });
    expect(seen).toEqual(["bad", "ok"]);
    expect(b.store.size().accounts).toBe(1);
  });

  test("signing in again replaces the old session rather than adding one", async () => {
    const b = browser();
    await ensureAccount(b.client);
    const key = await exportKey(b.client);
    const before = b.cookie();
    await signIn(key, b.client);
    expect(b.cookie()).not.toBe(before);
    expect(b.store.size().sessions).toBe(1);
  });
});

describe("cookies", () => {
  test("over https: __Host- prefix, Secure, HttpOnly, SameSite=Lax, Path=/", async () => {
    const auth = kauth();
    const res = await auth.handle(post("register", await proofBody(auth), {}, "https://site.test"));
    const c = res.headers.get("set-cookie")!;
    expect(c).toMatch(/^__Host-selfseal=[A-Za-z0-9_-]{43};/);
    for (const part of ["Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age="]) expect(c).toContain(part);
    expect(c).not.toContain("Domain");
  });

  test("behind a TLS proxy (x-forwarded-proto: https) it is still Secure", async () => {
    const auth = kauth();
    const res = await auth.handle(post("register", await proofBody(auth), { "x-forwarded-proto": "https" }));
    expect(res.headers.get("set-cookie")).toContain("Secure");
  });

  test("on plain http (local development) the cookie works without Secure", async () => {
    const auth = kauth();
    const c = (await auth.handle(post("register", await proofBody(auth)))).headers.get("set-cookie")!;
    expect(c).toMatch(/^selfseal=/);
    expect(c).not.toContain("Secure");
  });
});

describe("request checks", () => {
  test("a cross-site request is refused (login CSRF)", async () => {
    const auth = kauth();
    const body = await proofBody(auth);
    expect((await auth.handle(post("register", body, { "sec-fetch-site": "cross-site" }))).status).toBe(403);
    expect((await auth.handle(post("register", body, { "sec-fetch-site": "", origin: "http://evil.test" }))).status).toBe(403);
  });

  test("a form post (not JSON) is refused", async () => {
    const auth = kauth();
    expect((await auth.handle(post("challenge", "{}", { "content-type": "text/plain" }))).status).toBe(415);
  });

  test("a non-browser client with no Origin header is allowed", async () => {
    const auth = kauth();
    const res = await auth.handle(new Request(`${ORIGIN}/api/auth/challenge`, { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "203.0.113.9" }, body: "{}" }));
    expect(res.status).toBe(200);
  });


  test("a streamed body with no length is cut off at the cap", async () => {
    const auth = kauth();
    let pulled = 0;
    const stream = new ReadableStream({ pull(c) { pulled++; c.enqueue(new Uint8Array(8192)); } });
    const req = new Request(`${ORIGIN}/api/auth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: stream, duplex: "half" } as RequestInit);
    expect((await auth.handle(req)).status).toBe(413);
    expect(pulled).toBeLessThan(10);
  });

  test("the cap counts bytes, not characters", async () => {
    const auth = kauth();
    expect((await auth.handle(post("register", { pad: "ş".repeat(9000) }))).status).toBe(413);
  });

  test("an oversized body is refused before parsing", async () => {
    const auth = kauth();
    expect((await auth.handle(post("register", { pad: "x".repeat(40_000) }))).status).toBe(413);
  });

  test("unknown routes 404, other methods 405, malformed JSON 400", async () => {
    const auth = kauth();
    expect((await auth.handle(post("nope", {}))).status).toBe(404);
    expect((await auth.handle(new Request(`${ORIGIN}/api/auth/challenge`))).status).toBe(405);
    expect((await auth.handle(post("login", "{not json"))).status).toBe(400);
  });

  test("a bad or replayed proof is 401 with a reason; an unknown key at login is 404", async () => {
    const auth = kauth();
    const body = await proofBody(auth);
    const bad = await auth.handle(post("login", { ...body, signature: body.signature.slice(0, -4) + "AAAA" }));
    expect([bad.status, (await bad.json()).error]).toEqual([401, "invalid-signature"]);
    const replay = await auth.handle(post("login", body));
    expect([replay.status, (await replay.json()).error]).toEqual([401, "expired"]);
    expect((await auth.handle(post("login", await proofBody(auth)))).status).toBe(404);
  });

  test("registering a key that already has an account is 409", async () => {
    const auth = kauth();
    const seed = generateSeed();
    const { publicKey } = await seedToKeys(seed);
    for (const expected of [201, 409]) {
      const { nonce } = await (await auth.handle(post("challenge", {}))).json();
      const res = await auth.handle(post("register", { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, "t")) }));
      expect(res.status).toBe(expected);
    }
  });

  test("basePath moves the routes", async () => {
    const auth = kauth({ basePath: "/auth" });
    expect((await auth.handle(new Request(`${ORIGIN}/auth/challenge`, { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "203.0.113.9" }, body: "{}" }))).status).toBe(200);
  });
});

describe("rate limits", () => {
  test("with no trusted address the handler fails loudly instead of limiting nobody or everybody", async () => {
    const plain = createSelfseal({ store: memoryStore<string>(), app: "t" });
    await expect(plain.handle(post("challenge", {}, { "x-forwarded-for": "6.6.6.6", "cf-connecting-ip": "6.6.6.6" }))).rejects.toThrow(/trustProxy/);
  });

  test("forwarding headers are trusted only when trustProxy names the one your proxy sets", async () => {
    const seen: (string | null)[] = [];
    const limiter = (_b: string, key: string) => (seen.push(key), 0);
    const proxied = kauth({ rateLimit: limiter, trustProxy: "x-forwarded-for" });
    await proxied.handle(post("challenge", {}, { "x-forwarded-for": "6.6.6.6, 10.0.0.7", "cf-connecting-ip": "1.2.3.4" }));
    expect(seen).toEqual(["10.0.0.7"]);
  });

  test("a runtime that knows the socket address (Bun.serve) is used without configuration", async () => {
    const seen: string[] = [];
    const auth = kauth({ rateLimit: (_b, key) => (seen.push(key), 0) });
    await auth.handle(post("challenge", {}, { "x-forwarded-for": "6.6.6.6" }), { requestIP: () => ({ address: "9.9.9.9" }) });
    expect(seen).toEqual(["9.9.9.9"]);
  });

  test("the limiter's memory stays bounded under many addresses", () => {
    const limit = memoryLimiter({}, () => 0, 1000);
    for (let i = 0; i < 5000; i++) limit("challenge", `ip${i}`);
    expect(limit.size()).toBeLessThanOrEqual(1000);
  });

  test("challenges are limited per client address, and the limit is per address", async () => {
    const auth = kauth({ rateLimit: memoryLimiter({ challenge: [2, 60_000] }) });
    const from = (ip: string) => auth.handle(post("challenge", {}, { "x-real-ip": ip }));
    expect((await from("1.1.1.1")).status).toBe(200);
    expect((await from("1.1.1.1")).status).toBe(200);
    const limited = await from("1.1.1.1");
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toMatch(/^\d+$/);
    expect((await from("2.2.2.2")).status).toBe(200);
  });

  test("a window resets after it passes", async () => {
    let t = 0;
    const limit = memoryLimiter({ challenge: [1, 1000] }, () => t);
    expect(await limit("challenge", "a")).toBe(0);
    expect(await limit("challenge", "a")).toBeGreaterThan(0);
    t = 1001;
    expect(await limit("challenge", "a")).toBe(0);
  });

  test("rateLimit: false turns it off", async () => {
    const auth = kauth({ rateLimit: false });
    for (let i = 0; i < 100; i++) expect((await auth.handle(post("challenge", {}))).status).toBe(200);
  });
});

describe("origin checks", () => {
  test("a challenge can be fetched from anywhere: it sets nothing", async () => {
    const auth = kauth();
    expect((await auth.handle(post("challenge", {}, { origin: "chrome-extension://abc", "sec-fetch-site": "cross-site" }))).status).toBe(200);
  });

  test("Origin: null or a malformed Origin is refused, not a crash", async () => {
    const auth = kauth();
    const body = await proofBody(auth);
    for (const origin of ["null", "::nonsense"]) expect((await auth.handle(post("login", body, { origin, "sec-fetch-site": "" }))).status).toBe(403);
  });

  test("Sec-Fetch-Site: same-origin is believed even when a proxy rewrote Host", async () => {
    const auth = kauth();
    const res = await auth.handle(post("register", await proofBody(auth), { host: "internal:3000" }));
    expect(res.status).toBe(201);
  });
});

describe("sessions", () => {
  test("POST /session answers with the signed-in account, or 401", async () => {
    const b = browser();
    expect((await b.fetch("/api/auth/session", { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "203.0.113.9" }, body: "{}" })).status).toBe(401);
    const user = (await ensureAccount<{ id: string }>(b.client)).user!;
    const res = await b.fetch("/api/auth/session", { method: "POST", headers: { "content-type": "application/json", "x-real-ip": "203.0.113.9" }, body: "{}" });
    expect([res.status, (await res.json()).id]).toEqual([200, user.id]);
  });

  test("account() takes the Headers a server component has (Next's headers())", async () => {
    const auth = kauth({ rateLimit: false });
    const cookie = (await auth.handle(post("register", await proofBody(auth)))).headers.get("set-cookie")!.split(";")[0];
    // Next fills x-forwarded-proto on every request; http there is local development.
    expect((await auth.account(new Headers({ cookie, "x-forwarded-proto": "http" })))?.id).toBeString();
    // Without it the scheme is unknown, so only the __Host- name counts: a plantable plain cookie never does.
    expect(await auth.account(new Headers({ cookie }))).toBeNull();
    expect(await auth.account(new Headers({ cookie, "x-forwarded-proto": "https" }))).toBeNull();
    const secure = cookie.replace(/^selfseal=/, "__Host-selfseal=");
    expect((await auth.account(new Headers({ cookie: secure })))?.id).toBeString();
    expect((await auth.account(new Headers({ cookie: secure, "x-forwarded-proto": "https" })))?.id).toBeString();
  });

  test("over https a plain-named cookie (plantable from a subdomain) is ignored; logout clears both names", async () => {
    const auth = kauth({ rateLimit: false });
    const cookie = (await auth.handle(post("register", await proofBody(auth)))).headers.get("set-cookie")!.split(";")[0];
    expect(cookie.startsWith("selfseal=")).toBe(true);
    expect(await auth.account(new Request(`${ORIGIN}/`, { headers: { cookie, "x-forwarded-proto": "https" } }))).toBeNull();
    const out = await auth.handle(post("logout", {}, { cookie }));
    const cleared = out.headers.getSetCookie();
    expect(cleared.some((c) => c.startsWith("selfseal=;"))).toBe(true);
    expect(cleared.some((c) => c.startsWith("__Host-selfseal=;"))).toBe(true);
    expect(await auth.account(new Request(`${ORIGIN}/`, { headers: { cookie } }))).toBeNull();
  });
});

describe("signing out everywhere", () => {
  test("logout-all ends every session of the account, clears this cookie, and leaves other accounts alone", async () => {
    const s = site();
    const a = browser(s), b = browser(s), other = browser(s);
    await ensureAccount(a.client);
    await signIn(await exportKey(a.client), b.client);
    await ensureAccount(other.client);
    const res = await a.fetch("/api/auth/logout-all", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(res.status).toBe(200);
    expect(res.headers.getSetCookie().some((c) => /Max-Age=0/.test(c))).toBe(true);
    expect([await a.me(), await b.me()]).toEqual([null, null]);
    expect(await other.me()).not.toBeNull();
  });

  test("logout-all needs a session (401) and, with a cookie, this app's own pages (403)", async () => {
    const s = site();
    expect((await s.auth.handle(post("logout-all", {}))).status).toBe(401);
    const b = browser(s);
    await ensureAccount(b.client);
    const cross = await s.auth.handle(post("logout-all", {}, { cookie: b.cookie(), origin: "https://evil.test", "sec-fetch-site": "cross-site" }));
    expect(cross.status).toBe(403);
    expect(await b.me()).not.toBeNull();
  });

  test("a bearer token can end every session too, and sets no cookie", async () => {
    const auth = kauth({ rateLimit: false });
    const ext = { origin: "chrome-extension://abc", "sec-fetch-site": "cross-site" };
    const { token } = await (await auth.handle(post("register", await proofBody(auth, { session: "token" }), ext))).json();
    const bearer = new Request(`${ORIGIN}/`, { headers: { authorization: `Bearer ${token}` } });
    expect(await auth.account(bearer, { allowBearer: true })).not.toBeNull();
    expect((await auth.handle(post("logout-all", { session: "token" }, { ...ext, authorization: "Bearer nope" }))).status).toBe(401);
    const out = await auth.handle(post("logout-all", { session: "token" }, { ...ext, authorization: `Bearer ${token}` }));
    expect([out.status, out.headers.get("set-cookie")]).toEqual([200, null]);
    expect(await auth.account(bearer, { allowBearer: true })).toBeNull();
  });
});

describe("key rotation", () => {
  async function rotateBody(auth: ReturnType<typeof createSelfseal>, oldSeed: string, oldAlg: "ed25519" | "ml-dsa-65" = "ml-dsa-65") {
    const next = generateSeed();
    const { publicKey } = await seedToKeys(next);
    const { nonce } = await (await auth.handle(post("challenge", {}))).json();
    return {
      next,
      body: {
        publicKey,
        nonce,
        signature: await signMessage(next, authMessage(nonce, "t")),
        previousKey: (await seedToKeys(oldSeed, oldAlg)).publicKey,
        previousSignature: await signMessage(oldSeed, rotateMessage(nonce, await accountId(publicKey), "t"), oldAlg),
      },
    };
  }

  async function registered(auth: ReturnType<typeof createSelfseal>, alg: "ed25519" | "ml-dsa-65" = "ml-dsa-65") {
    const seed = generateSeed();
    const { nonce } = await (await auth.handle(post("challenge", {}))).json();
    const res = await auth.handle(post("register", { publicKey: (await seedToKeys(seed, alg)).publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, "t"), alg) }));
    return { seed, user: (await res.json()) as { id: string }, cookie: res.headers.get("set-cookie")!.split(";")[0] };
  }

  test("the account moves to the new key: same id, old key retired (410), old sessions ended", async () => {
    const auth = kauth();
    const { seed, user, cookie } = await registered(auth);
    const { next, body } = await rotateBody(auth, seed);
    const res = await auth.handle(post("rotate", body));
    expect([res.status, (await res.json()).id]).toEqual([200, user.id]);
    expect(await auth.account(new Request(`${ORIGIN}/`, { headers: { cookie } }))).toBeNull();

    const old = await auth.handle(post("login", await proofFor(auth, seed)));
    expect([old.status, (await old.json()).error]).toEqual([410, "key-replaced"]);
    expect((await auth.handle(post("register", await proofFor(auth, seed)))).status).toBe(410);
    expect((await auth.handle(post("login", await proofFor(auth, next)))).status).toBe(200);
  });

  test("an ed25519 account can rotate onto ml-dsa-65", async () => {
    const auth = kauth();
    const { seed, user } = await registered(auth, "ed25519");
    const res = await auth.handle(post("rotate", (await rotateBody(auth, seed, "ed25519")).body));
    expect([res.status, (await res.json()).id]).toEqual([200, user.id]);
  });

  test("without the current key's signature nothing moves", async () => {
    const auth = kauth();
    const { seed } = await registered(auth);
    const { body } = await rotateBody(auth, seed);
    const forged = await auth.handle(post("rotate", { ...body, previousSignature: body.signature }));
    expect(forged.status).toBe(401);
    expect((await auth.handle(post("login", await proofFor(auth, seed)))).status).toBe(200);
  });

  test("a sign-in racing a rotation never leaves a session for the retired key", async () => {
    const store = memoryStore<string>();
    const auth = kauth({ store });
    const { seed, user } = await registered(auth);
    const { body } = await rotateBody(auth, seed);
    const save = store.saveSession;
    let raced = false;
    store.saveSession = async (...args) => {
      await save(...args);
      if (!raced) (raced = true), await auth.handle(post("rotate", body)); // lands after the login's proof
    };
    const res = await auth.handle(post("login", await proofFor(auth, seed)));
    expect(res.status).toBe(410);
    expect(store.size().sessions).toBe(1); // only the rotation's own
    expect((await store.accountById(user.id))?.accountId).not.toBe(await accountId((await seedToKeys(seed)).publicKey));
  });

  test("a leaked, retired key cannot be adopted by another account", async () => {
    const auth = kauth();
    const victim = await registered(auth);
    await auth.handle(post("rotate", (await rotateBody(auth, victim.seed)).body)); // victim moves off the leaked key
    const thief = await registered(auth);
    // The thief's account tries to move onto the victim's retired key.
    const { nonce } = await (await auth.handle(post("challenge", {}))).json();
    const leaked = (await seedToKeys(victim.seed)).publicKey;
    const res = await auth.handle(post("rotate", {
      publicKey: leaked, nonce, signature: await signMessage(victim.seed, authMessage(nonce, "t")),
      previousKey: (await seedToKeys(thief.seed)).publicKey,
      previousSignature: await signMessage(thief.seed, rotateMessage(nonce, await accountId(leaked), "t")),
    }));
    expect([res.status, (await res.json()).error]).toEqual([410, "key-replaced"]);
    expect((await auth.handle(post("login", await proofFor(auth, victim.seed)))).status).toBe(410);
  });

  test("a key that has no account cannot rotate", async () => {
    const auth = kauth();
    expect((await auth.handle(post("rotate", (await rotateBody(auth, generateSeed())).body))).status).toBe(404);
  });
});

describe("passkey vaults", () => {
  const blob = { credentialId: "Y3JlZA", iv: "aXZpdml2aXZpdml2", ciphertext: "Y2lwaGVy" };

  test("saving needs a session; opening returns the sealed blob by credential id", async () => {
    const b = browser();
    const send = (route: string, body: unknown) => b.fetch(`/api/auth/${route}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    expect((await send("vault", blob)).status).toBe(401);
    await ensureAccount(b.client);
    expect((await send("vault", blob)).status).toBe(200);
    const opened = await send("vault/open", { credentialId: blob.credentialId });
    expect(await opened.json()).toEqual({ iv: blob.iv, ciphertext: blob.ciphertext });
    expect((await send("vault/open", { credentialId: "bm9uZQ" })).status).toBe(404);
    expect((await send("vault", { ...blob, iv: "!" })).status).toBe(400);
  });
});

describe("tokens for clients without cookies (extensions, apps)", () => {
  test("session: 'token' returns a bearer token instead of a cookie, honoured only where allowed", async () => {
    const auth = kauth();
    const res = await auth.handle(post("register", await proofBody(auth, { session: "token" }), { origin: "chrome-extension://abc", "sec-fetch-site": "cross-site" }));
    expect(res.status).toBe(201);
    expect(res.headers.get("set-cookie")).toBeNull();
    const { token, user } = await res.json();
    const req = new Request(`${ORIGIN}/`, { headers: { authorization: `Bearer ${token}` } });
    expect((await auth.account(req, { allowBearer: true }))?.id).toBe(user.id);
    expect(await auth.account(req)).toBeNull();
  });

  test("token mode never reads or clears the cookie session", async () => {
    const auth = kauth();
    const cookie = (await auth.handle(post("register", await proofBody(auth)))).headers.get("set-cookie")!.split(";")[0];
    const out = await auth.handle(post("logout", { session: "token" }, { cookie, "sec-fetch-site": "cross-site" }));
    expect(out.headers.get("set-cookie")).toBeNull();
    expect(await auth.account(new Request(`${ORIGIN}/`, { headers: { cookie } }))).not.toBeNull();
    await auth.handle(post("login", await proofBody(auth, { session: "token" }), { cookie }));
    expect(await auth.account(new Request(`${ORIGIN}/`, { headers: { cookie } }))).not.toBeNull();
  });
});

async function proofFor(auth: ReturnType<typeof createSelfseal>, seed: string) {
  const { nonce } = await (await auth.handle(post("challenge", {}))).json();
  return { publicKey: (await seedToKeys(seed)).publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, "t")) };
}
