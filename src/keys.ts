// Isomorphic (browser, Node 22+, Bun, workers). The 32-byte seed IS the account: whoever holds it
// signs in on any device. Each algorithm derives its own key pair from that one seed, so the
// same 24 words work whatever the account type.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { fromBase64Url, sha256, toBase64Url, utf8 } from "./base64.js";
import { SelfsealError } from "./errors.js";

export const ALGORITHMS = ["ml-dsa-65", "ed25519"] as const;
export type Algorithm = (typeof ALGORITHMS)[number];
/** Post-quantum (FIPS 204) by default. ed25519 is for accounts made before it. */
export const DEFAULT_ALGORITHM: Algorithm = "ml-dsa-65";

const PUBLIC_KEY_BYTES: Record<Algorithm, number> = { "ml-dsa-65": 1952, ed25519: 32 };
const SIGNATURE_BYTES: Record<Algorithm, number> = { "ml-dsa-65": 3309, ed25519: 64 };
const PKCS8_ED25519_PREFIX = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

/** Domain-separated so a signature can never be replayed as anything but a sign-in to this app. */
export function authMessage(nonce: string, app = "selfseal"): string {
  return `${app}-auth:v1:${nonce}`;
}

/** What the current key signs to hand its account to `nextAccountId`. */
export function rotateMessage(nonce: string, nextAccountId: string, app = "selfseal"): string {
  return `${app}-rotate:v1:${nonce}:${nextAccountId}`;
}

export function generateSeed(): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
}

function seedBytes(seed: string): Uint8Array<ArrayBuffer> {
  let raw: Uint8Array<ArrayBuffer>;
  try {
    raw = fromBase64Url(seed.trim());
  } catch {
    throw new SelfsealError("invalid-seed");
  }
  if (raw.length !== 32) throw new SelfsealError("invalid-seed");
  return raw;
}

const checkAlgorithm = (a: string): Algorithm => {
  if (!(ALGORITHMS as readonly string[]).includes(a)) throw new SelfsealError("unknown-algorithm", a);
  return a as Algorithm;
};

// ed25519 uses the seed as its private key unchanged (RFC 8032), so keys made before this library stay valid.
async function ed25519Key(seed: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  pkcs8.set(PKCS8_ED25519_PREFIX);
  pkcs8.set(seed, PKCS8_ED25519_PREFIX.length);
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
}

// ML-DSA gets its own 32 bytes through HKDF, so no algorithm ever sees another's key material.
async function mlDsaKeys(seed: Uint8Array<ArrayBuffer>) {
  const base = await crypto.subtle.importKey("raw", seed, "HKDF", false, ["deriveBits"]);
  const xi = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: utf8("selfseal/ml-dsa-65/v1") }, base, 256);
  return ml_dsa65.keygen(new Uint8Array(xi));
}

const tag = (algorithm: Algorithm, bytes: Uint8Array) => `${algorithm}:${toBase64Url(bytes)}`;

/** The public key, tagged with its algorithm ("ml-dsa-65:…"); safe to store and share. */
export async function seedToKeys(seed: string, algorithm: Algorithm = DEFAULT_ALGORITHM): Promise<{ algorithm: Algorithm; publicKey: string }> {
  const raw = seedBytes(seed);
  if (checkAlgorithm(algorithm) === "ed25519") {
    const jwk = await crypto.subtle.exportKey("jwk", await ed25519Key(raw));
    return { algorithm, publicKey: tag(algorithm, fromBase64Url(jwk.x!)) };
  }
  return { algorithm, publicKey: tag(algorithm, (await mlDsaKeys(raw)).publicKey) };
}

export async function signMessage(seed: string, message: string, algorithm: Algorithm = DEFAULT_ALGORITHM): Promise<string> {
  const raw = seedBytes(seed);
  if (checkAlgorithm(algorithm) === "ed25519") {
    return toBase64Url(new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, await ed25519Key(raw), utf8(message))));
  }
  return toBase64Url(ml_dsa65.sign(utf8(message), (await mlDsaKeys(raw)).secretKey));
}

/** Reads a tagged key; an untagged one is a raw ed25519 key, as stored before keys carried a tag. */
export function parsePublicKey(publicKey: string): { algorithm: Algorithm; bytes: Uint8Array<ArrayBuffer> } {
  const at = publicKey.indexOf(":");
  const algorithm = at === -1 ? "ed25519" : checkAlgorithm(publicKey.slice(0, at));
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = fromBase64Url(publicKey.slice(at + 1));
  } catch {
    throw new SelfsealError("invalid-public-key");
  }
  if (bytes.length !== PUBLIC_KEY_BYTES[algorithm]) throw new SelfsealError("invalid-public-key");
  return { algorithm, bytes };
}

/** The one stored form of a key: tagged and canonically encoded. Throws on a malformed key. */
export function canonicalPublicKey(publicKey: string): string {
  const { algorithm, bytes } = parsePublicKey(publicKey);
  return tag(algorithm, bytes);
}

/**
 * A malformed key or signature is a failed verification, never an exception. A runtime fault
 * (say, WebCrypto without Ed25519) still throws, so a misconfigured server is not read as bad signatures.
 */
export async function verifySignature(publicKey: string, message: string, signature: string): Promise<boolean> {
  let algorithm: Algorithm, bytes: Uint8Array<ArrayBuffer>, sig: Uint8Array<ArrayBuffer>, edKey: CryptoKey | undefined;
  try {
    ({ algorithm, bytes } = parsePublicKey(publicKey));
    sig = fromBase64Url(signature);
    // A runtime may reject 32 bytes that aren't a curve point: that is a bad key, not a fault.
    if (algorithm === "ed25519") edKey = await crypto.subtle.importKey("raw", bytes, { name: "Ed25519" }, false, ["verify"]);
  } catch {
    return false;
  }
  if (sig.length !== SIGNATURE_BYTES[algorithm]) return false;
  if (edKey) return crypto.subtle.verify({ name: "Ed25519" }, edKey, sig, utf8(message));
  return ml_dsa65.verify(sig, utf8(message), bytes);
}

/** A short, URL-safe, stable id for an account's key (SHA-256 of the tagged key); untagged and tagged ed25519 keys share it. */
export async function accountId(publicKey: string): Promise<string> {
  return sha256(canonicalPublicKey(publicKey));
}
