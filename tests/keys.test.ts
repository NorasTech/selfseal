import { describe, expect, test } from "bun:test";
import {
  accountId,
  authMessage,
  DEFAULT_ALGORITHM,
  generateSeed,
  SelfsealError,
  parsePublicKey,
  seedToKeys,
  signMessage,
  toBase64Url,
  verifySignature,
} from "../src/index.js";

const fixedSeed = toBase64Url(new Uint8Array(32).fill(7));

describe("keys", () => {
  test("ML-DSA-65 is the default account type", async () => {
    expect(DEFAULT_ALGORITHM).toBe("ml-dsa-65");
    const { algorithm, publicKey } = await seedToKeys(generateSeed());
    expect(algorithm).toBe("ml-dsa-65");
    expect(publicKey.startsWith("ml-dsa-65:")).toBe(true);
    expect(parsePublicKey(publicKey).bytes.length).toBe(1952);
  });

  for (const algorithm of ["ml-dsa-65", "ed25519"] as const) {
    test(`${algorithm}: a signature made from a seed verifies against its public key`, async () => {
      const seed = generateSeed();
      const { publicKey } = await seedToKeys(seed, algorithm);
      const msg = authMessage("nonce-123");
      const sig = await signMessage(seed, msg, algorithm);
      expect(await verifySignature(publicKey, msg, sig)).toBe(true);
    });

    test(`${algorithm}: the same seed always yields the same public key (another device)`, async () => {
      const seed = generateSeed();
      expect((await seedToKeys(seed, algorithm)).publicKey).toBe((await seedToKeys(seed, algorithm)).publicKey);
    });

    test(`${algorithm}: a signature over a different nonce is rejected`, async () => {
      const seed = generateSeed();
      const { publicKey } = await seedToKeys(seed, algorithm);
      const sig = await signMessage(seed, authMessage("nonce-a"), algorithm);
      expect(await verifySignature(publicKey, authMessage("nonce-b"), sig)).toBe(false);
    });

    test(`${algorithm}: another seed's key does not verify the signature`, async () => {
      const sig = await signMessage(generateSeed(), "m", algorithm);
      const { publicKey } = await seedToKeys(generateSeed(), algorithm);
      expect(await verifySignature(publicKey, "m", sig)).toBe(false);
    });
  }

  test("one seed gives unrelated keys per algorithm, and a signature never crosses them", async () => {
    const seed = generateSeed();
    const ed = await seedToKeys(seed, "ed25519");
    const sig = await signMessage(seed, "m", "ml-dsa-65");
    expect(await verifySignature(ed.publicKey, "m", sig)).toBe(false);
  });

  // Golden vectors: a change here would lock every existing account out.
  test("ed25519 derivation is byte-identical to the reference (raw seed as the private key)", async () => {
    const { publicKey } = await seedToKeys(fixedSeed, "ed25519");
    expect(publicKey).toBe("ed25519:6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw");
    expect(await signMessage(fixedSeed, "legacy-auth:v1:n", "ed25519")).toBe(
      "CxtnYy4665na_2JZMID03iuQwvEsRNjPj68xeq_VeU5koAm0CQhCHLPVJBxsmqIhR4-yw-eeZZPuNyYUjmm8BQ",
    );
  });

  test("ml-dsa-65 derivation is stable (HKDF of the seed into FIPS 204 keygen)", async () => {
    const { publicKey } = await seedToKeys(fixedSeed, "ml-dsa-65");
    expect(await accountId(publicKey)).toBe("YVPmF0mxkGljzVvzzIg2cpbMbFxkzAUIF_duH4PVn2c");
  });

  test("an untagged key is read as ed25519, so keys stored before tagging keep working", async () => {
    const seed = generateSeed();
    const { publicKey } = await seedToKeys(seed, "ed25519");
    const bare = publicKey.slice("ed25519:".length);
    expect(parsePublicKey(bare).algorithm).toBe("ed25519");
    expect(await verifySignature(bare, "m", await signMessage(seed, "m", "ed25519"))).toBe(true);
    expect(await accountId(bare)).toBe(await accountId(publicKey));
  });

  test("account ids are short, URL-safe and differ per key", async () => {
    const a = await accountId((await seedToKeys(generateSeed())).publicKey);
    const b = await accountId((await seedToKeys(generateSeed())).publicKey);
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a).not.toBe(b);
  });

  test("garbage keys or signatures are rejected, not thrown", async () => {
    expect(await verifySignature("not-a-key", "m", "not-a-sig")).toBe(false);
    expect(await verifySignature("ml-dsa-65:AAAA", "m", "AAAA")).toBe(false);
    expect(await verifySignature("rsa:AAAA", "m", "AAAA")).toBe(false);
  });

  test("a malformed seed is rejected with a code", async () => {
    const err = await seedToKeys("short").catch((e) => e);
    expect(err).toBeInstanceOf(SelfsealError);
    expect(err.code).toBe("invalid-seed");
  });

  test("the auth message is domain-separated per app", () => {
    expect(authMessage("n")).toBe("selfseal-auth:v1:n");
    expect(authMessage("n", "legacy")).toBe("legacy-auth:v1:n");
  });
});

describe("strict encoding", () => {
  test("base64url rejects other alphabets, padding and non-canonical trailing bits", async () => {
    const { fromBase64Url } = await import("../src/index.js");
    expect(() => fromBase64Url("ab+/")).toThrow();
    expect(() => fromBase64Url("AQ==")).toThrow();
    expect(() => fromBase64Url("AR")).toThrow(); // 0x01 is "AQ"; "AR" sets discarded bits
    expect(() => fromBase64Url("A Q")).toThrow();
    expect(fromBase64Url("AQ")).toEqual(new Uint8Array([1]));
  });

  test("a key in a second spelling is not accepted as a different string for the same key", async () => {
    const { publicKey } = await seedToKeys(fixedSeed, "ed25519"); // contains "-", so the "+" spelling differs
    expect(() => parsePublicKey(publicKey.replace(/-/g, "+"))).toThrow();
    expect(() => parsePublicKey(publicKey + "=")).toThrow();
  });
});
