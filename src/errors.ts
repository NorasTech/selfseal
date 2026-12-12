// Errors carry a stable code (and the offending value as `detail`) so apps can word them in their own language.
export type SelfsealErrorCode =
  | "invalid-seed"
  | "invalid-public-key"
  | "unknown-algorithm"
  | "phrase-length"
  | "phrase-unknown-word"
  | "phrase-checksum"
  | "invalid-vault"
  | "vault-owned"
  | "passkey-cancelled"
  | "passkey-unsupported"
  | "storage-unavailable"
  | "no-key"
  | "rotation-pending";

const TEXT: Record<SelfsealErrorCode, (detail?: string) => string> = {
  "invalid-seed": () => "Invalid key: it must be 32 bytes",
  "invalid-public-key": () => "Invalid public key",
  "unknown-algorithm": (d) => `Unknown key algorithm: ${d}`,
  "phrase-length": (d) => `It must be 24 words; there are ${d}`,
  "phrase-unknown-word": (d) => `"${d}" isn't in the word list; check the spelling`,
  "phrase-checksum": () => "The words are valid but the order doesn't match; check the order",
  "invalid-vault": (d) => `Invalid ${d}`,
  "vault-owned": () => "This passkey belongs to another account",
  "passkey-cancelled": () => "No passkey was chosen",
  "passkey-unsupported": () => "This device's passkey can't protect your key; save it to your password manager instead",
  "storage-unavailable": () => "This browser can't keep your key here (private mode or storage turned off)",
  "no-key": () => "There is no key in this browser",
  "rotation-pending": () => "A key change is still being confirmed; try again in a few minutes",
};

export class SelfsealError extends Error {
  override name = "SelfsealError";
  constructor(
    readonly code: SelfsealErrorCode,
    readonly detail?: string,
  ) {
    super(TEXT[code](detail));
  }
}
