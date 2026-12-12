// Ready-made routes over the standard Request/Response: Next.js route handlers, Bun.serve, Hono,
// workers. One handler serves every POST {basePath}/… route the client calls, with the HTTP-side
// defenses on: same-origin cookie flows, JSON only, a body cap, __Host- cookies, rate limits.
import { randomToken } from "./base64.js";
import { SelfsealError } from "./errors.js";
import {
  createChallenge,
  proveRotation,
  putVault,
  createSession,
  endAllSessions,
  endSession,
  proveKey,
  sessionUser,
  type Account,
  type AccountStore,
  type ChallengeStore,
  type SessionStore,
  type VaultStore,
} from "./server.js";

export type Bucket = "challenge" | "register" | "login";
/** Returns 0 to allow, or the seconds until the caller may try again. */
export type Limiter = (bucket: Bucket, key: string) => number | Promise<number>;

export type SelfsealOptions = {
  store: ChallengeStore & SessionStore<string> & AccountStore & VaultStore<string>;
  /** Domain separation for signatures; the client passes the same value. */
  app: string;
  /** Default "/api/auth". */
  basePath?: string;
  /** What the routes answer with, and what the client gets as `user`. Default { id }. */
  view?: (account: Account) => unknown;
  /**
   * Runs after the key is proven and before the account is created, with the request body (extra
   * fields from ensureAccount({ register })). Return a Response to refuse: a failed bot check, a bad name.
   * Two racing sign-ups of one key both run it; the loser then gets 409.
   */
  onRegister?: (ctx: { request: Request; body: Record<string, unknown>; accountId: string; publicKey: string }) => void | Response | Promise<void | Response>;
  /** Default 365 days. */
  sessionTtlMs?: number;
  /** Default: per-address limits in this process' memory. Pass your own for several processes, or false. */
  rateLimit?: Limiter | false;
  /**
   * The header your reverse proxy sets to the client address. Rate limits need an address; a
   * Request has none, and a header no proxy overwrites is the client's to forge. Not needed where
   * the runtime passes it (Bun.serve: `fetch: (req, server) => auth.handle(req, server)`).
   */
  trustProxy?: "x-forwarded-for" | "x-real-ip" | "cf-connecting-ip";
};

/** What Bun.serve passes as the handler's second argument. */
export type Peer = { requestIP?(request: Request): { address: string } | null };

const MAX_BODY = 16 * 1024; // an ML-DSA-65 proof is ~7 KB
const SESSION_TTL_MS = 365 * 24 * 3_600_000;

/**
 * Fixed windows per address, in this process. Defaults: 60 challenges/min, 10 registrations/10 min,
 * 30 logins/min. At most `maxKeys` addresses are tracked; the oldest are dropped first.
 */
export function memoryLimiter(limits: Partial<Record<Bucket, [count: number, windowMs: number]>> = {}, now = Date.now, maxKeys = 50_000) {
  const rules: Record<Bucket, [number, number]> = { challenge: [60, 60_000], register: [10, 600_000], login: [30, 60_000], ...limits };
  const hits = new Map<string, { n: number; reset: number }>(); // insertion order = age
  const limiter = (bucket: Bucket, key: string) => {
    const [max, windowMs] = rules[bucket];
    const t = now();
    const id = `${bucket}:${key}`;
    let h = hits.get(id);
    if (!h || h.reset <= t) {
      hits.delete(id);
      while (hits.size >= maxKeys) hits.delete(hits.keys().next().value!);
      h = { n: 0, reset: t + windowMs };
      hits.set(id, h);
    }
    return ++h.n > max ? Math.ceil((h.reset - t) / 1000) : 0;
  };
  return Object.assign(limiter, { size: () => hits.size }) satisfies Limiter;
}

/** The body as text, or null once it passes `max` bytes; stops reading there. */
async function readCapped(r: Request, max: number): Promise<string | null> {
  if (!r.body) return "";
  const reader = r.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const c of chunks) (all.set(c, at), (at += c.byteLength));
  return new TextDecoder().decode(all);
}

const json = (data: unknown, status = 200, headers: HeadersInit = {}) => {
  const h = new Headers(headers);
  h.set("content-type", "application/json");
  h.set("cache-control", "no-store");
  return new Response(JSON.stringify(data), { status, headers: h });
};
const fail = (error: string, status: number, headers?: HeadersInit) => json({ error }, status, headers);

// Behind a TLS-terminating proxy the request URL says http; the proxy's header says what the browser used.
const isHttps = (r: Request) => new URL(r.url).protocol === "https:" || r.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() === "https";
// Over https only the __Host- name counts: a sibling subdomain can plant a plain "selfseal" cookie
// on this host, but not a __Host- one.
function readCookie(r: Request, https = isHttps(r)): string | null {
  const name = https ? "__Host-selfseal" : "selfseal";
  for (const part of (r.headers.get("cookie") ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name && v.join("=")) return v.join("=");
  }
  return null;
}

function cookie(name: string, value: string, maxAgeSec: number, secure: boolean) {
  return `${name}=${value}; Path=/; Max-Age=${maxAgeSec}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}
const setCookie = (r: Request, token: string, maxAgeSec: number) =>
  isHttps(r) ? cookie("__Host-selfseal", token, maxAgeSec, true) : cookie("selfseal", token, maxAgeSec, false);
const clearCookies = (r: Request): [string, string][] => [
  ["set-cookie", cookie("__Host-selfseal", "", 0, true)],
  ["set-cookie", cookie("selfseal", "", 0, isHttps(r))],
];
const bearerOf = (r: Request) => /^Bearer\s+(\S+)$/.exec(r.headers.get("authorization") ?? "")?.[1] ?? null;

const ROUTES = new Set(["challenge", "session", "register", "login", "rotate", "logout", "logout-all", "vault", "vault/open"]);

export function createSelfseal(o: SelfsealOptions) {
  const basePath = (o.basePath ?? "/api/auth").replace(/\/$/, "");
  const ttl = o.sessionTtlMs ?? SESSION_TTL_MS;
  const limit = o.rateLimit === false ? null : (o.rateLimit ?? memoryLimiter());
  const view = o.view ?? ((a: Account) => ({ id: a.id }));

  function clientAddress(r: Request, peer?: Peer): string | null {
    const fromRuntime = peer?.requestIP?.(r)?.address;
    if (fromRuntime) return fromRuntime;
    if (!o.trustProxy) return null;
    const v = r.headers.get(o.trustProxy);
    // x-forwarded-for: the last entry is the one the nearest proxy appended; earlier ones are the client's own words.
    return (o.trustProxy === "x-forwarded-for" ? v?.split(",").at(-1) : v)?.trim() || null;
  }

  // A browser marks every request with where it came from; only this app's own pages may use its cookie.
  function sameOrigin(r: Request): boolean {
    const site = r.headers.get("sec-fetch-site");
    if (site === "same-origin" || site === "none") return true; // set by the browser, not the page
    if (site) return false;
    const origin = r.headers.get("origin");
    if (!origin) return true; // not a browser: no ambient cookie to abuse
    try {
      const host = r.headers.get("x-forwarded-host")?.split(",")[0]?.trim() ?? r.headers.get("host") ?? new URL(r.url).host;
      return new URL(origin).host === host;
    } catch {
      return false; // "null" (sandboxed frame, opaque origin) or garbage
    }
  }

  async function limited(bucket: Bucket, r: Request, peer?: Peer): Promise<Response | null> {
    if (!limit) return null;
    const key = clientAddress(r, peer);
    // One shared bucket would let anyone lock everyone out, and none would be no limit at all: say so.
    if (!key)
      throw new Error(
        "selfseal: rate limits need the client address. Behind a proxy pass trustProxy (the header it sets); under Bun.serve pass the server: auth.handle(req, server); or turn limits off with rateLimit: false.",
      );
    const wait = await limit(bucket, key);
    return wait > 0 ? fail("rate-limited", 429, { "retry-after": String(wait) }) : null;
  }

  async function openSession(r: Request, account: Account, tokenMode: boolean, status: number): Promise<Response> {
    const { token, expiresAt } = await createSession(o.store, account.id, { ttlMs: ttl });
    // A rotation that landed between the proof and this save would leave a session for a retired
    // key; checked after saving, so the rotation's own cleanup covers the other order.
    if ((await o.store.accountById(account.id))?.accountId !== account.accountId) {
      await endSession(o.store, token);
      return fail("key-replaced", 410);
    }
    if (tokenMode) return json({ user: view(account), token, expiresAt }, status);
    // Signing in replaces whatever session this browser held.
    const old = readCookie(r);
    if (old) await endSession(o.store, old);
    return json(view(account), status, { "set-cookie": setCookie(r, token, Math.floor(ttl / 1000)) });
  }

  async function sessionAccount(r: Request, tokenMode: boolean): Promise<Account | null> {
    const token = tokenMode ? bearerOf(r) : readCookie(r);
    if (!token) return null;
    const id = await sessionUser(o.store, token);
    return id === null ? null : o.store.accountById(id);
  }

  async function handle(request: Request, peer?: Peer): Promise<Response> {
    const path = new URL(request.url).pathname;
    const action = path.startsWith(`${basePath}/`) ? path.slice(basePath.length + 1) : "";
    if (!ROUTES.has(action)) return fail("not-found", 404);
    if (request.method !== "POST") return fail("method-not-allowed", 405, { allow: "POST" });
    if (!(request.headers.get("content-type") ?? "").toLowerCase().startsWith("application/json")) return fail("json-only", 415);

    if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY) return fail("too-large", 413);
    const text = await readCapped(request, MAX_BODY);
    if (text === null) return fail("too-large", 413);
    let body: Record<string, unknown>;
    try {
      body = text ? JSON.parse(text) : {};
      if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error();
    } catch {
      return fail("bad-request", 400);
    }

    // A challenge sets nothing, so anyone may ask. Token mode never reads or sets the cookie, so a
    // cross-site caller gains nothing from it; every cookie flow must come from this app's pages.
    if (action === "challenge") return (await limited("challenge", request, peer)) ?? json({ nonce: await createChallenge(o.store) });
    const tokenMode = body.session === "token";
    if (!tokenMode && !sameOrigin(request)) return fail("cross-site", 403);

    switch (action) {
      case "logout": {
        const token = tokenMode ? bearerOf(request) : readCookie(request);
        if (token) await endSession(o.store, token);
        return json({ ok: true }, 200, tokenMode ? {} : clearCookies(request));
      }
      case "logout-all": {
        const account = await sessionAccount(request, tokenMode);
        if (!account) return fail("no-session", 401);
        await endAllSessions(o.store, account.id);
        return json({ ok: true }, 200, tokenMode ? {} : clearCookies(request));
      }
      case "session": {
        const account = await sessionAccount(request, tokenMode);
        return account ? json(view(account)) : fail("no-session", 401);
      }
      case "vault": {
        const tooMany = await limited("register", request, peer);
        if (tooMany) return tooMany;
        const account = await sessionAccount(request, tokenMode);
        if (!account) return fail("no-session", 401);
        try {
          await putVault(o.store, account.id, body);
        } catch (e) {
          if (e instanceof SelfsealError) return fail(e.code, e.code === "vault-owned" ? 409 : 400);
          throw e;
        }
        return json({ ok: true });
      }
      case "vault/open": {
        const tooMany = await limited("login", request, peer);
        if (tooMany) return tooMany;
        const sealed = typeof body.credentialId === "string" ? await o.store.vault(body.credentialId) : null;
        return sealed ? json(sealed) : fail("no-vault", 404);
      }
      case "rotate": {
        const tooMany = await limited("login", request, peer);
        if (tooMany) return tooMany;
        const proof = await proveRotation(o.store, body, { app: o.app });
        if (!proof.ok) return fail(proof.reason, proof.reason === "bad-request" ? 400 : 401);
        if (await o.store.isRetired(proof.next.accountId)) return fail("key-replaced", 410);
        const account = await o.store.findAccount(proof.previous.accountId);
        if (!account) return (await o.store.isRetired(proof.previous.accountId)) ? fail("key-replaced", 410) : fail("no-account", 404);
        if (!(await o.store.rotateKey(account.id, proof.previous.accountId, proof.next))) return fail("key-taken", 409);
        return openSession(request, { ...account, ...proof.next }, tokenMode, 200);
      }
    }

    // register and login: the same proof, a different use of it.
    const tooMany = await limited(action === "register" ? "register" : "login", request, peer);
    if (tooMany) return tooMany;
    const proof = await proveKey(o.store, body, { app: o.app });
    if (!proof.ok) return fail(proof.reason, proof.reason === "bad-request" ? 400 : 401);
    const existing = await o.store.findAccount(proof.accountId);

    if (action === "login") {
      if (existing) return openSession(request, existing, tokenMode, 200);
      return (await o.store.isRetired(proof.accountId)) ? fail("key-replaced", 410) : fail("no-account", 404);
    }

    if (existing) return fail("account-exists", 409);
    if (await o.store.isRetired(proof.accountId)) return fail("key-replaced", 410);
    const refused = await o.onRegister?.({ request, body, accountId: proof.accountId, publicKey: proof.publicKey });
    if (refused) return refused;
    const account: Account = { id: randomToken(16), accountId: proof.accountId, publicKey: proof.publicKey, createdAt: Date.now() };
    if (!(await o.store.createAccount(account))) return fail("account-exists", 409);
    return openSession(request, account, tokenMode, 201);
  }

  /**
   * The signed-in account of a request: its cookie, or a bearer token where you opt in. Takes the
   * Request, or only its Headers (a Next.js server component's `await headers()`). With Headers the
   * scheme comes from x-forwarded-proto, which Next always sets; without it only the __Host- cookie
   * counts, so a plain cookie planted from a sibling subdomain never does.
   */
  async function account(source: Request | Headers, { allowBearer = false }: { allowBearer?: boolean } = {}): Promise<Account | null> {
    const isRequest = typeof (source as Request).url === "string";
    const request = isRequest ? (source as Request) : ({ headers: source } as Request);
    const https = isRequest ? isHttps(request) : request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() !== "http";
    const token = (allowBearer ? bearerOf(request) : null) ?? readCookie(request, https);
    if (!token) return null;
    const id = await sessionUser(o.store, token);
    return id === null ? null : o.store.accountById(id);
  }

  return { handle, account };
}
