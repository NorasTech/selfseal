// Shared test setup: the real handler in-process, and a "browser" that calls it with a cookie jar.
import { memorySeedStore } from "../src/client.js";
import { createSelfseal, type SelfsealOptions } from "../src/handler.js";
import { memoryStore } from "../src/server.js";

export const ORIGIN = "http://site.test";

/** The handler as tests use it: memory store, the address from x-real-ip (which post() sets). */
export const kauth = (opts: Partial<SelfsealOptions> = {}) => createSelfseal({ store: memoryStore<string>(), app: "t", trustProxy: "x-real-ip", ...opts });

export function site(opts: Partial<SelfsealOptions> = {}) {
  const store = memoryStore<string>();
  return { store, auth: createSelfseal({ store, app: "t", trustProxy: "x-real-ip", ...opts }) };
}

/** A browser on ORIGIN: same-origin fetches with its own cookie jar and key store. Pass a site to share one server. */
export function browser(opts: Partial<SelfsealOptions> | ReturnType<typeof site> = {}, origin = ORIGIN) {
  const { store, auth } = "auth" in opts ? opts : site(opts as Partial<SelfsealOptions>);
  let cookie = "";
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    headers.set("origin", origin);
    headers.set("sec-fetch-site", "same-origin");
    headers.set("x-real-ip", "203.0.113.1");
    if (cookie) headers.set("cookie", cookie);
    const res = await auth.handle(new Request(new URL(String(input), origin), { ...init, headers }));
    const set = res.headers.get("set-cookie");
    if (set) cookie = /Max-Age=0/.test(set) ? "" : set.split(";")[0];
    return res;
  }) as typeof globalThis.fetch;
  const seeds = memorySeedStore();
  const me = () => auth.account(new Request(`${origin}/`, { headers: cookie ? { cookie } : {} }));
  return { store, auth, fetch, seeds, me, cookie: () => cookie, client: { fetch, store: seeds, app: "t" } };
}

export function post(action: string, body: unknown, headers: Record<string, string> = {}, base = ORIGIN) {
  return new Request(`${base}/api/auth/${action}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: base, "sec-fetch-site": "same-origin", "x-real-ip": "203.0.113.1", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

