// The behaviour every store must have; run against each adapter.
import { expect, test } from "bun:test";
import type { AccountStore, ChallengeStore, SessionStore, VaultStore } from "../src/server.js";

type Store = ChallengeStore & SessionStore<string> & VaultStore<string> & AccountStore;
const account = (n: number) => ({ id: `id${n}`, accountId: `acc${n}`, publicKey: `ed25519:pk${n}`, createdAt: 1000 + n });

export function storeContract(name: string, make: () => Store) {
  test(`${name}: a challenge is taken once, atomically`, async () => {
    const s = make();
    await s.saveChallenge("n1", 2000, 1000);
    expect(await s.takeChallenge("n1")).toBe(2000);
    expect(await s.takeChallenge("n1")).toBeNull();
    expect(await s.takeChallenge("never")).toBeNull();
  });

  test(`${name}: saving a challenge prunes expired ones`, async () => {
    const s = make();
    await s.saveChallenge("old", 1500, 1000);
    await s.saveChallenge("new", 9000, 2000);
    expect(await s.takeChallenge("old")).toBeNull();
    expect(await s.takeChallenge("new")).toBe(9000);
  });

  test(`${name}: sessions find their account until expiry, and can be deleted`, async () => {
    const s = make();
    await s.saveSession("h1", "id1", 5000, 1000);
    expect(await s.findSession("h1", 4999)).toBe("id1");
    expect(await s.findSession("h1", 5000)).toBeNull();
    await s.deleteSession("h1");
    expect(await s.findSession("h1", 0)).toBeNull();
  });

  test(`${name}: deleteSessions ends every session of one account and no other`, async () => {
    const s = make();
    await s.saveSession("a1", "id1", 9000, 1000);
    await s.saveSession("a2", "id1", 9000, 1000);
    await s.saveSession("b1", "id2", 9000, 1000);
    await s.deleteSessions("id1");
    expect([await s.findSession("a1", 1000), await s.findSession("a2", 1000), await s.findSession("b1", 1000)]).toEqual([null, null, "id2"]);
  });

  test(`${name}: an account id can be created once; lookups by account id and by id`, async () => {
    const s = make();
    expect(await s.createAccount(account(1))).toBe(true);
    expect(await s.createAccount({ ...account(1), id: "other" })).toBe(false);
    expect(await s.findAccount("acc1")).toEqual(account(1));
    expect(await s.accountById("id1")).toEqual(account(1));
    expect(await s.findAccount("nope")).toBeNull();
    expect(await s.accountById("nope")).toBeNull();
  });

  test(`${name}: vaults keep their owner and can be replaced by them`, async () => {
    const s = make();
    await s.saveVault({ credentialId: "c1", iv: "iv", ciphertext: "ct" }, "id1", 1);
    expect(await s.vaultOwner("c1")).toBe("id1");
    await s.saveVault({ credentialId: "c1", iv: "iv2", ciphertext: "ct2" }, "id1", 2);
    expect(await s.vault("c1")).toEqual({ iv: "iv2", ciphertext: "ct2" });
    expect(await s.vault("none")).toBeNull();
    expect(await s.vaultOwner("none")).toBeNull();
  });

  test(`${name}: rotating a key swaps it, retires the old one, and ends sessions and vaults`, async () => {
    const s = make();
    await s.createAccount(account(1));
    await s.saveSession("h1", "id1", 9000, 1000);
    await s.saveVault({ credentialId: "c1", iv: "iv", ciphertext: "ct" }, "id1", 1);
    expect(await s.rotateKey("id1", "acc1", { accountId: "acc9", publicKey: "ml-dsa-65:pk9" })).toBe(true);
    expect(await s.findAccount("acc1")).toBeNull();
    expect(await s.findAccount("acc9")).toEqual({ ...account(1), accountId: "acc9", publicKey: "ml-dsa-65:pk9" });
    expect(await s.isRetired("acc1")).toBe(true);
    expect(await s.isRetired("acc9")).toBe(false);
    expect(await s.findSession("h1", 0)).toBeNull();
    expect(await s.vault("c1")).toBeNull();
  });

  test(`${name}: a rotation from a key the account no longer has, or onto a taken key, changes nothing`, async () => {
    const s = make();
    await s.createAccount(account(1));
    await s.createAccount(account(2));
    expect(await s.rotateKey("id1", "acc-stale", { accountId: "acc9", publicKey: "x" })).toBe(false);
    expect(await s.rotateKey("id1", "acc1", { accountId: "acc2", publicKey: "x" })).toBe(false);
    expect(await s.findAccount("acc1")).toEqual(account(1));
    expect(await s.isRetired("acc1")).toBe(false);
  });

  test(`${name}: a passkey bound to one account is never moved to another`, async () => {
    const s = make();
    await s.saveVault({ credentialId: "c1", iv: "iv", ciphertext: "ct" }, "id1", 1);
    await s.saveVault({ credentialId: "c1", iv: "evil", ciphertext: "evil" }, "id2", 2);
    expect(await s.vaultOwner("c1")).toBe("id1");
    expect(await s.vault("c1")).toEqual({ iv: "iv", ciphertext: "ct" });
  });

  test(`${name}: no account can rotate onto a retired key`, async () => {
    const s = make();
    await s.createAccount(account(1));
    await s.createAccount(account(2));
    expect(await s.rotateKey("id1", "acc1", { accountId: "acc9", publicKey: "x" })).toBe(true); // acc1 retired
    expect(await s.rotateKey("id2", "acc2", { accountId: "acc1", publicKey: "y" })).toBe(false);
    expect(await s.findAccount("acc1")).toBeNull();
  });
}
