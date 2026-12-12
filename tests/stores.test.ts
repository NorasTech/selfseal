import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { memoryStore } from "../src/server.js";
import { sqliteStore } from "../src/sqlite.js";
import { storeContract } from "./store-contract.js";

// node:sqlite runs in the Node smoke script (scripts/node-check.mjs); bun has no node:sqlite.

describe("memoryStore", () => storeContract("memory", () => memoryStore<string>()));
describe("sqliteStore (bun:sqlite)", () => {
  storeContract("bun:sqlite", () => sqliteStore(new Database(":memory:")));

  test("tables carry a prefix so they sit beside the app's own", () => {
    const db = new Database(":memory:");
    sqliteStore(db);
    const names = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as { name: string }[]).map((r) => r.name);
    expect(names).toEqual(["keyauth_accounts", "keyauth_challenges", "keyauth_retired_keys", "keyauth_sessions", "keyauth_vaults"]);
  });

  test("opening twice on the same database is safe", () => {
    const db = new Database(":memory:");
    sqliteStore(db);
    expect(() => sqliteStore(db)).not.toThrow();
  });
});
