// Ready-made routes over the standard Request/Response: Next.js route handlers, Bun.serve, Hono,
// workers. One handler serves POST {basePath}/challenge, /register, /login and /logout with the
// HTTP-side defenses on: same-origin only, JSON only, a body cap, __Host- cookies, rate limits.
import { randomToken } from "./base64.js";
import { canonicalPublicKey } from "./keys.js";
import {
  createChallenge,
  createSession,
  endSession,
  proveKey,
  sessionUser,
  type Account,
  type AccountStore,
  type ChallengeStore,
  type SessionStore,
} from "./server.js";

export type Bucket = "challenge" | "register" | "login";
/** Returns 0 to allow, or the seconds until the caller may try again. */
export type Limiter = (bucket: Bucket, key: string) => number | Promise<number>;

export type KeyauthOptions = {
  store: ChallengeStore & SessionStore<string> & AccountStore;
  /** Domain separation for signatures; the client passes the same value. */
  app: string;
  /** Default "/api/auth". */
  basePath?: string;
  /** What register and login answer with, and what the client gets as `user`. Default { id }. */
  view?: (account: Account) => unknown;
  /**
   * Runs after the key is proven and before the account is created, with the request body (extra
   * fields from ensureAccount({ register })). Return a Response to refuse: a failed bot check, a bad name.
   */
  onRegister?: (ctx: { request: Request; body: Record<string, unknown>; accountId: string; publicKey: string }) => void | Response | Promise<void | Response>;
  /** Default 365 days. */
  sessionTtlMs?: number;
  /** Other origins of this app allowed to call the routes (e.g. "https://app.example.com"). */
  allowedOrigins?: string[];
  /** Default: per-address limits in this process' memory. Pass your own for several processes, or false. */
  rateLimit?: Limiter | false;
  /** The client address for rate limits. Default: cf-connecting-ip, x-real-ip, then the last x-forwarded-for (set by your proxy). */
  clientKey?: (request: Request) => string;
};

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

// A Request carries no socket address, so this reads what a proxy in front wrote. The last
// x-forwarded-for entry is the one the nearest proxy appended; earlier ones are the client's own words.
// With no proxy these headers are the client's to forge: pass clientKey from your runtime
// (Bun: server.requestIP(req)?.address) or turn the limits off.
const defaultClientKey = (r: Request) =>
  r.headers.get("cf-connecting-ip") ?? r.headers.get("x-real-ip") ?? r.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim() ?? "unknown";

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

const json = (data: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...headers } });
const fail = (error: string, status: number, headers?: Record<string, string>) => json({ error }, status, headers);

// Behind a TLS-terminating proxy the request URL says http; the proxy's header says what the browser used.
const isHttps = (r: Request) => new URL(r.url).protocol === "https:" || r.headers.get("x-forwarded-proto")?.split(",")[0]?.trim() === "https";
const cookieName = (secure: boolean) => (secure ? "__Host-keyauth" : "keyauth");

function readCookie(r: Request): string | null {
  const name = cookieName(isHttps(r));
  for (const part of (r.headers.get("cookie") ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=") || null;
  }
  return null;
}

function setCookie(r: Request, token: string, maxAgeSec: number): string {
  const secure = isHttps(r);
  return `${cookieName(secure)}=${token}; Path=/; Max-Age=${maxAgeSec}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
}

export function createKeyauth(o: KeyauthOptions) {
  const basePath = (o.basePath ?? "/api/auth").replace(/\/$/, "");
  const ttl = o.sessionTtlMs ?? SESSION_TTL_MS;
  const limit = o.rateLimit === false ? null : (o.rateLimit ?? memoryLimiter());
  const clientKey = o.clientKey ?? defaultClientKey;
  const view = o.view ?? ((a: Account) => ({ id: a.id }));
  const allowed = new Set((o.allowedOrigins ?? []).map((u) => new URL(u).origin));

  // A browser marks every request with where it came from; only this app's own pages may set its cookie.
  function sameOrigin(r: Request): boolean {
    const origin = r.headers.get("origin");
    const site = r.headers.get("sec-fetch-site");
    if (origin && allowed.has(origin)) return true;
    if (site && site !== "same-origin" && site !== "none") return false;
    if (!origin) return true; // not a browser: no ambient cookie to abuse
    const host = r.headers.get("x-forwarded-host")?.split(",")[0]?.trim() ?? r.headers.get("host") ?? new URL(r.url).host;
    return new URL(origin).host === host;
  }

  async function limited(bucket: Bucket, r: Request): Promise<Response | null> {
    if (!limit) return null;
    const wait = await limit(bucket, clientKey(r));
    return wait > 0 ? fail("rate-limited", 429, { "retry-after": String(wait) }) : null;
  }

  async function openSession(r: Request, account: Account, body: Record<string, unknown>, status: number): Promise<Response> {
    // Signing in replaces whatever session this browser held.
    const old = readCookie(r);
    if (old) await endSession(o.store, old);
    const { token, expiresAt } = await createSession(o.store, account.id, { ttlMs: ttl });
    if (body.session === "token") return json({ user: view(account), token, expiresAt }, status);
    return json(view(account), status, { "set-cookie": setCookie(r, token, Math.floor(ttl / 1000)) });
  }

  async function handle(request: Request): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (!path.startsWith(`${basePath}/`)) return fail("not-found", 404);
    const action = path.slice(basePath.length + 1);
    if (!["challenge", "register", "login", "logout"].includes(action)) return fail("not-found", 404);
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

    // Token sessions set no cookie, so a cross-site caller gains nothing; cookie flows must be same-origin.
    const wantsCookie = body.session !== "token";
    if (wantsCookie && !sameOrigin(request)) return fail("cross-site", 403);

    if (action === "logout") {
      const token = readCookie(request) ?? /^Bearer\s+(\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
      if (token) await endSession(o.store, token);
      return json({ ok: true }, 200, { "set-cookie": setCookie(request, "", 0) });
    }

    if (action === "challenge") return (await limited("challenge", request)) ?? json({ nonce: await createChallenge(o.store) });

    const tooMany = await limited(action === "register" ? "register" : "login", request);
    if (tooMany) return tooMany;
    const proof = await proveKey(o.store, body, { app: o.app });
    if (!proof.ok) return fail(proof.reason, proof.reason === "bad-request" ? 400 : 401);

    if (action === "login") {
      const account = await o.store.findAccount(proof.accountId);
      return account ? openSession(request, account, body, 200) : fail("no-account", 404);
    }

    if (await o.store.findAccount(proof.accountId)) return fail("account-exists", 409);
    const refused = await o.onRegister?.({ request, body, accountId: proof.accountId, publicKey: proof.publicKey });
    if (refused) return refused;
    const account: Account = { id: randomToken(16), accountId: proof.accountId, publicKey: canonicalPublicKey(proof.publicKey), createdAt: Date.now() };
    if (!(await o.store.createAccount(account))) return fail("account-exists", 409);
    return openSession(request, account, body, 201);
  }

  /** The signed-in account of a request: its cookie, or a bearer token where you opt in. */
  async function account(request: Request, { allowBearer = false }: { allowBearer?: boolean } = {}): Promise<Account | null> {
    const bearer = allowBearer ? /^Bearer\s+(\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1] : undefined;
    const token = bearer ?? readCookie(request);
    if (!token) return null;
    const id = await sessionUser(o.store, token);
    return id === null ? null : o.store.accountById(id);
  }

  return { handle, account };
}
