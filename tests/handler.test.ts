import { describe, expect, test } from "bun:test";
import { ensureAccount, signOut } from "../src/client.js";
import { createKeyauth, memoryLimiter, type KeyauthOptions } from "../src/handler.js";
import { authMessage, generateSeed, seedToKeys, signMessage } from "../src/index.js";
import { memoryStore } from "../src/server.js";

const ORIGIN = "http://site.test";

/** A browser on ORIGIN: same-origin fetches with a cookie jar, routed straight into the handler. */
function browser(opts: Partial<KeyauthOptions> = {}, origin = ORIGIN) {
  const store = memoryStore<string>();
  const auth = createKeyauth({ store, app: "t", ...opts });
  let cookie = "";
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    headers.set("origin", origin);
    headers.set("sec-fetch-site", "same-origin");
    if (cookie) headers.set("cookie", cookie);
    const res = await auth.handle(new Request(new URL(String(input), origin), { ...init, headers }));
    const set = res.headers.get("set-cookie");
    if (set) cookie = /Max-Age=0/.test(set) ? "" : set.split(";")[0];
    return res;
  }) as typeof globalThis.fetch;
  const m = new Map<string, string>();
  const storage = { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), removeItem: (k: string) => void m.delete(k) };
  const me = () => auth.account(new Request(`${origin}/`, { headers: cookie ? { cookie } : {} }));
  return { store, auth, fetch, storage, me, cookie: () => cookie, client: { fetch, storage, app: "t" } };
}

async function proofBody(auth: ReturnType<typeof createKeyauth>, extra: Record<string, unknown> = {}) {
  const seed = generateSeed();
  const { publicKey } = await seedToKeys(seed);
  const { nonce } = await (await auth.handle(post("challenge", {}))).json();
  return { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, "t")), ...extra };
}

function post(action: string, body: unknown, headers: Record<string, string> = {}, base = ORIGIN) {
  return new Request(`${base}/api/auth/${action}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: base, "sec-fetch-site": "same-origin", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("routes end to end with the client", () => {
  test("the first visit creates an account and a session cookie; the next visit signs into it", async () => {
    const b = browser();
    const first = await ensureAccount<{ id: string }>(b.client);
    expect(first.created).toBe(true);
    expect((await b.me())?.id).toBe(first.user.id);
    const again = await ensureAccount<{ id: string }>(b.client);
    expect(again).toEqual({ created: false, user: first.user });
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
    expect(user.short).toHaveLength(4);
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
    const before = b.cookie();
    await ensureAccount(b.client);
    expect(b.cookie()).not.toBe(before);
    expect(b.store.size().sessions).toBe(1);
  });
});

describe("cookies", () => {
  test("over https: __Host- prefix, Secure, HttpOnly, SameSite=Lax, Path=/", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const res = await auth.handle(post("register", await proofBody(auth), {}, "https://site.test"));
    const c = res.headers.get("set-cookie")!;
    expect(c).toMatch(/^__Host-keyauth=[A-Za-z0-9_-]{43};/);
    for (const part of ["Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age="]) expect(c).toContain(part);
    expect(c).not.toContain("Domain");
  });

  test("behind a TLS proxy (x-forwarded-proto: https) it is still Secure", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const res = await auth.handle(post("register", await proofBody(auth), { "x-forwarded-proto": "https" }));
    expect(res.headers.get("set-cookie")).toContain("Secure");
  });

  test("on plain http (local development) the cookie works without Secure", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const c = (await auth.handle(post("register", await proofBody(auth)))).headers.get("set-cookie")!;
    expect(c).toMatch(/^keyauth=/);
    expect(c).not.toContain("Secure");
  });
});

describe("request checks", () => {
  test("a cross-site request is refused (login CSRF)", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const body = await proofBody(auth);
    expect((await auth.handle(post("register", body, { "sec-fetch-site": "cross-site" }))).status).toBe(403);
    expect((await auth.handle(post("register", body, { "sec-fetch-site": "", origin: "http://evil.test" }))).status).toBe(403);
  });

  test("a form post (not JSON) is refused", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    expect((await auth.handle(post("challenge", "{}", { "content-type": "text/plain" }))).status).toBe(415);
  });

  test("a non-browser client with no Origin header is allowed", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const res = await auth.handle(new Request(`${ORIGIN}/api/auth/challenge`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }));
    expect(res.status).toBe(200);
  });

  test("allowedOrigins admits another origin of the app", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t", allowedOrigins: ["https://app.site.test"] });
    expect((await auth.handle(post("challenge", {}, { origin: "https://app.site.test", "sec-fetch-site": "same-site" }))).status).toBe(200);
  });

  test("a streamed body with no length is cut off at the cap", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    let pulled = 0;
    const stream = new ReadableStream({ pull(c) { pulled++; c.enqueue(new Uint8Array(8192)); } });
    const req = new Request(`${ORIGIN}/api/auth/register`, { method: "POST", headers: { "content-type": "application/json" }, body: stream, duplex: "half" } as RequestInit);
    expect((await auth.handle(req)).status).toBe(413);
    expect(pulled).toBeLessThan(10);
  });

  test("the cap counts bytes, not characters", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    expect((await auth.handle(post("register", { pad: "ş".repeat(9000) }))).status).toBe(413);
  });

  test("an oversized body is refused before parsing", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    expect((await auth.handle(post("register", { pad: "x".repeat(40_000) }))).status).toBe(413);
  });

  test("unknown routes 404, other methods 405, malformed JSON 400", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    expect((await auth.handle(post("nope", {}))).status).toBe(404);
    expect((await auth.handle(new Request(`${ORIGIN}/api/auth/challenge`))).status).toBe(405);
    expect((await auth.handle(post("login", "{not json"))).status).toBe(400);
  });

  test("a bad or replayed proof is 401 with a reason; an unknown key at login is 404", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const body = await proofBody(auth);
    const bad = await auth.handle(post("login", { ...body, signature: body.signature.slice(0, -4) + "AAAA" }));
    expect([bad.status, (await bad.json()).error]).toEqual([401, "invalid-signature"]);
    const replay = await auth.handle(post("login", body));
    expect([replay.status, (await replay.json()).error]).toEqual([401, "expired"]);
    expect((await auth.handle(post("login", await proofBody(auth)))).status).toBe(404);
  });

  test("registering a key that already has an account is 409", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const seed = generateSeed();
    const { publicKey } = await seedToKeys(seed);
    for (const expected of [201, 409]) {
      const { nonce } = await (await auth.handle(post("challenge", {}))).json();
      const res = await auth.handle(post("register", { publicKey, nonce, signature: await signMessage(seed, authMessage(nonce, "t")) }));
      expect(res.status).toBe(expected);
    }
  });

  test("basePath moves the routes", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t", basePath: "/auth" });
    expect((await auth.handle(new Request(`${ORIGIN}/auth/challenge`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }))).status).toBe(200);
  });
});

describe("rate limits", () => {
  test("the client key is the address the nearest proxy saw, not one the client wrote first", async () => {
    const seen: string[] = [];
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t", rateLimit: (_b, key) => (seen.push(key), 0) });
    await auth.handle(post("challenge", {}, { "x-forwarded-for": "6.6.6.6, 10.0.0.7" }));
    expect(seen).toEqual(["10.0.0.7"]);
  });

  test("the limiter's memory stays bounded under many addresses", () => {
    const limit = memoryLimiter({}, () => 0, 1000);
    for (let i = 0; i < 5000; i++) limit("challenge", `ip${i}`);
    expect(limit.size()).toBeLessThanOrEqual(1000);
  });

  test("challenges are limited per client address, and the limit is per address", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t", rateLimit: memoryLimiter({ challenge: [2, 60_000] }) });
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
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t", rateLimit: false });
    for (let i = 0; i < 100; i++) expect((await auth.handle(post("challenge", {}))).status).toBe(200);
  });
});

describe("tokens for clients without cookies (extensions, apps)", () => {
  test("session: 'token' returns a bearer token instead of a cookie, honoured only where allowed", async () => {
    const auth = createKeyauth({ store: memoryStore<string>(), app: "t" });
    const res = await auth.handle(post("register", await proofBody(auth, { session: "token" }), { origin: "chrome-extension://abc", "sec-fetch-site": "cross-site" }));
    expect(res.status).toBe(201);
    expect(res.headers.get("set-cookie")).toBeNull();
    const { token, user } = await res.json();
    const req = new Request(`${ORIGIN}/`, { headers: { authorization: `Bearer ${token}` } });
    expect((await auth.account(req, { allowBearer: true }))?.id).toBe(user.id);
    expect(await auth.account(req)).toBeNull();
  });
});
