// Where the browser keeps its key. The default store encrypts the record with a non-extractable
// AES key that lives beside it in IndexedDB: the seed is never plaintext in storage, so tools that
// sweep localStorage or storage dumps for keys find nothing. It is NOT protection from a script
// running in the page (it can use the same CryptoKey) or from a copy of the browser profile (the
// key is on that disk too). Against those, lock the seed with a passkey (client lockWithPasskey).
import { fromBase64Url, utf8 } from "./base64.js";
import { SelfsealError } from "./errors.js";
import { ALGORITHMS, type Algorithm } from "./keys.js";

export type Held = { seed: string; algorithm: Algorithm };
/** A key sent to the server in a rotation; `at` is when, so a reply still in flight isn't given up early. */
export type Pending = Held & { at: number };

export type SeedRecord = (
  | ({ kind: "seed" } & Held)
  /** Only a passkey can open it: the PRF-sealed seed, as the server's vault holds it. */
  | { kind: "locked"; algorithm: Algorithm; credentialId: string; iv: string; ciphertext: string }
) & {
  /** A new key sent to the server (rotateKey) but not yet confirmed; settled on the next sign-in. */
  next?: Pending;
};

export interface SeedStore {
  /** Names the record; also the Web Locks name that keeps two tabs from signing up at once. */
  readonly name: string;
  read(): Promise<SeedRecord | null>;
  /** Must reject when the record could not be kept (quota, private mode, no IndexedDB). */
  write(record: SeedRecord): Promise<void>;
  clear(): Promise<void>;
}

/** For tests and server-side rendering: nothing survives a reload. */
export function memorySeedStore(name = "selfseal.seed"): SeedStore {
  let record: SeedRecord | null = null;
  return {
    name,
    read: async () => (record ? structuredClone(record) : null),
    write: async (r) => void (record = structuredClone(r)),
    clear: async () => void (record = null),
  };
}

type Sealed = { v: 1; key: CryptoKey; iv: Uint8Array<ArrayBuffer>; ciphertext: ArrayBuffer };
const DB = "selfseal";
const TABLE = "records";

function idb(): IDBFactory {
  const f = (globalThis as { indexedDB?: IDBFactory }).indexedDB;
  if (!f) throw new SelfsealError("storage-unavailable", "indexedDB");
  return f;
}

const done = <T>(req: IDBRequest<T>) =>
  new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });

function open(): Promise<IDBDatabase> {
  const req = idb().open(DB, 1);
  req.onupgradeneeded = () => req.result.createObjectStore(TABLE);
  return done(req);
}

async function run<T>(mode: IDBTransactionMode, op: (t: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    const tx = db.transaction(TABLE, mode);
    const result = done(op(tx.objectStore(TABLE)));
    result.catch(() => {}); // the transaction's own failure below is the one reported
    // A write counts only once its transaction committed.
    await new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onerror = tx.onabort = () => reject(tx.error ?? new SelfsealError("storage-unavailable", "indexedDB"));
    });
    return result;
  } finally {
    db.close();
  }
}

const isAlgorithm = (a: unknown): a is Algorithm => (ALGORITHMS as readonly unknown[]).includes(a);

/**
 * IndexedDB, encrypted at rest under a non-extractable key (see the top of this file for what that
 * does and does not stop). A plaintext seed an earlier version left in localStorage under `name`
 * (with `${name}.algorithm`; none means ed25519) moves here on first read and is deleted there.
 */
export function browserSeedStore(name = "selfseal.seed"): SeedStore {
  async function write(record: SeedRecord) {
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, utf8(JSON.stringify(record)));
    await run("readwrite", (t) => t.put({ v: 1, key, iv, ciphertext } satisfies Sealed, name));
  }

  async function readSealed(): Promise<SeedRecord | null> {
    const sealed = (await run("readonly", (t) => t.get(name))) as Sealed | undefined;
    if (!sealed) return null;
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: sealed.iv }, sealed.key, sealed.ciphertext);
    return JSON.parse(new TextDecoder().decode(plain)) as SeedRecord;
  }

  async function migrateLegacy(): Promise<SeedRecord | null> {
    const ls = (globalThis as { localStorage?: Storage }).localStorage;
    const seed = ls?.getItem(name);
    if (!ls || !seed) return null;
    try {
      if (fromBase64Url(seed).length !== 32) return null;
    } catch {
      return null; // not a key: left where it is, untouched
    }
    const a = ls.getItem(`${name}.algorithm`);
    const record: SeedRecord = { kind: "seed", seed, algorithm: isAlgorithm(a) ? a : "ed25519" };
    await write(record);
    // Delete the plaintext only once the encrypted copy reads back the same.
    const back = await readSealed();
    if (back?.kind !== "seed" || back.seed !== seed) throw new SelfsealError("storage-unavailable", "verify");
    ls.removeItem(name);
    ls.removeItem(`${name}.algorithm`);
    return record;
  }

  return {
    name,
    write,
    async read() {
      return (await readSealed()) ?? (await migrateLegacy());
    },
    async clear() {
      await run("readwrite", (t) => t.delete(name));
    },
  };
}
