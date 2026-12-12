// Optional backup: a passkey (WebAuthn PRF) encrypts the seed on the device; the server keeps
// ciphertext it cannot open. Restoring on a new device needs only that passkey.
import { fromBase64Url, toBase64Url, utf8 } from "./base64.js";
import { SelfsealError } from "./errors.js";
import type { VaultBlob } from "./server.js";

type PrfResults = { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } } };
type AppOption = { app?: string };

const prfSalt = (app = "selfseal") => utf8(`${app}-prf-salt-v1`);

async function wrappingKey(prfOutput: BufferSource, app = "selfseal"): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", prfOutput, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: utf8(`${app}-vault-v1`) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** AES-256-GCM under a key derived (HKDF-SHA256) from the passkey's PRF output. */
export async function sealSeed(seed: string, prfOutput: BufferSource, { app }: AppOption = {}): Promise<{ iv: string; ciphertext: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await wrappingKey(prfOutput, app), fromBase64Url(seed));
  return { iv: toBase64Url(iv), ciphertext: toBase64Url(new Uint8Array(ct)) };
}

export async function openSeed(vault: { iv: string; ciphertext: string }, prfOutput: BufferSource, { app }: AppOption = {}): Promise<string> {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64Url(vault.iv) }, await wrappingKey(prfOutput, app), fromBase64Url(vault.ciphertext));
  return toBase64Url(new Uint8Array(pt));
}

export function passkeySupported(): boolean {
  return typeof window !== "undefined" && "PublicKeyCredential" in window && window.isSecureContext;
}

const prfOf = (cred: PublicKeyCredential) => (cred.getClientExtensionResults() as PrfResults).prf?.results?.first;

async function prfFromAssertion(app: string | undefined, allowId?: ArrayBuffer): Promise<{ credentialId: string; prf: ArrayBuffer }> {
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname,
      userVerification: "required",
      allowCredentials: allowId ? [{ type: "public-key", id: allowId }] : [],
      extensions: { prf: { eval: { first: prfSalt(app) } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new SelfsealError("passkey-cancelled");
  const prf = prfOf(cred);
  if (!prf) throw new SelfsealError("passkey-unsupported");
  return { credentialId: toBase64Url(new Uint8Array(cred.rawId)), prf };
}

/** Creates a passkey and seals the seed under it. `prf` is returned so the caller can check the seal opens. */
export async function createPasskeyVault(seed: string, o: AppOption & { rpName: string; userName: string }): Promise<{ vault: VaultBlob; prf: ArrayBuffer }> {
  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { name: o.rpName, id: location.hostname },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: o.userName, displayName: o.userName },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      extensions: { prf: { eval: { first: prfSalt(o.app) } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new SelfsealError("passkey-cancelled");
  if ((cred.getClientExtensionResults() as PrfResults).prf?.enabled === false) throw new SelfsealError("passkey-unsupported");
  // Some platforms only return PRF output on an assertion, not at creation.
  const prf = prfOf(cred) ?? (await prfFromAssertion(o.app, cred.rawId)).prf;
  return { vault: { credentialId: toBase64Url(new Uint8Array(cred.rawId)), ...(await sealSeed(seed, prf, o)) }, prf };
}

/** Creates a passkey for this account and returns the sealed seed; POST it to your vault route (see server putVault). */
export async function protectWithPasskey(seed: string, o: AppOption & { rpName: string; userName: string }): Promise<VaultBlob> {
  return (await createPasskeyVault(seed, o)).vault;
}

/** Opens a vault with the one passkey that sealed it (asks for that passkey by id). */
export async function openWithPasskey(vault: VaultBlob, o: AppOption = {}): Promise<string> {
  const { prf } = await prfFromAssertion(o.app, fromBase64Url(vault.credentialId).buffer as ArrayBuffer);
  return openSeed(vault, prf, o);
}

/** Lets the visitor pick any passkey for this site; returns its id and PRF output (for a vault fetched by that id). */
export async function pickPasskey(o: AppOption = {}): Promise<{ credentialId: string; prf: ArrayBuffer }> {
  return prfFromAssertion(o.app);
}

/** Picks a passkey on this device, fetches its vault through `fetchVault`, and decrypts the seed locally. */
export async function restoreFromPasskey(
  fetchVault: (credentialId: string) => Promise<{ iv: string; ciphertext: string }>,
  o: AppOption = {},
): Promise<string> {
  const { credentialId, prf } = await prfFromAssertion(o.app);
  return openSeed(await fetchVault(credentialId), prf, o);
}

/** Asks the browser's password manager to keep the seed (Chromium); false where unsupported. */
export async function offerToPasswordManager(userName: string, seed: string): Promise<boolean> {
  const PC = (globalThis as unknown as { PasswordCredential?: new (d: { id: string; name: string; password: string }) => Credential }).PasswordCredential;
  if (!PC) return false;
  await navigator.credentials.store(new PC({ id: userName, name: userName, password: seed }));
  return true;
}
