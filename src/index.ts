export { toBase64Url, fromBase64Url } from "./base64.js";
export { SelfsealError, type SelfsealErrorCode } from "./errors.js";
export {
  accountId,
  ALGORITHMS,
  authMessage,
  canonicalPublicKey,
  DEFAULT_ALGORITHM,
  generateSeed,
  parsePublicKey,
  rotateMessage,
  seedToKeys,
  signMessage,
  verifySignature,
  type Algorithm,
} from "./keys.js";
