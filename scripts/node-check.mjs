// Node 22.13+ check of the built package: node:sqlite store contract, end to end with rotation.
import { DatabaseSync } from "node:sqlite";
const L = new URL("../dist", import.meta.url).href;
const { createSelfseal } = await import(`${L}/handler.js`);
const { sqliteStore } = await import(`${L}/sqlite.js`);
const { ensureAccount, rotateKey, exportKey, signIn, memorySeedStore } = await import(`${L}/client.js`);
const db = new DatabaseSync(":memory:");
const auth = createSelfseal({ store: sqliteStore(db), app: "e2e", trustProxy: "x-real-ip" });
function browser() {
  let cookie = "";
  const fetch = async (input, init) => {
    const h = new Headers(init?.headers); h.set("origin", "https://site.test"); h.set("sec-fetch-site", "same-origin"); h.set("x-real-ip", "203.0.113.1");
    if (cookie) h.set("cookie", cookie);
    const res = await auth.handle(new Request(new URL(String(input), "https://site.test"), { ...init, headers: h }));
    const set = res.headers.get("set-cookie"); if (set) cookie = /Max-Age=0/.test(set) ? "" : set.split(";")[0];
    return res;
  };
  return { fetch, store: memorySeedStore(), app: "e2e" };
}
const a = browser(), b = browser();
const made = await ensureAccount(a);
const key = await exportKey(a);
await signIn(key, b);
const rotated = await rotateKey(a);
const other = await ensureAccount(b).catch((e) => `${e.status} ${e.message}`);
const q = (sql) => db.prepare(sql).get();
const rows = q("select (select count(*) from selfseal_accounts) a, (select count(*) from selfseal_sessions) s, (select count(*) from selfseal_retired_keys) r");
const ok = made.state === "created" && rotated.id === made.user.id && other === "410 key-replaced" && rows.a === 1 && rows.s === 1 && rows.r === 1;
console.log(process.version, ok ? "ok" : "FAILED", { state: made.state, sameId: rotated.id === made.user.id, other, ...rows });
if (!ok) process.exit(1);
