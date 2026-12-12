// The account seed as 24 words (BIP39): the same 32 bytes, written for a person instead of a
// machine. 256 bits + an 8-bit SHA-256 checksum = 264 bits = 24 words of 11 bits each, so the
// conversion is lossless and a typo or swapped word is caught before it can sign in.

import { BIP39_ENGLISH } from "./bip39-english.js";
import { SelfsealError } from "./errors.js";
import { fromBase64Url, toBase64Url } from "./base64.js";

export const PHRASE_WORDS = 24;
const INDEX = new Map(BIP39_ENGLISH.map((w, i) => [w, i]));

async function checksumByte(entropy: Uint8Array<ArrayBuffer>): Promise<number> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", entropy))[0];
}

export async function seedToWords(seed: string): Promise<string[]> {
  const entropy = fromBase64Url(seed.trim());
  if (entropy.length !== 32) throw new SelfsealError("invalid-seed");
  const bytes = [...entropy, await checksumByte(entropy)];
  const out: string[] = [];
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 11) {
      bits -= 11;
      out.push(BIP39_ENGLISH[(acc >> bits) & 0x7ff]);
    }
    acc &= (1 << bits) - 1;
  }
  return out;
}

// Lenient about how it was written down: case, any whitespace, and "1." / "1)" numbering.
function tokens(text: string): string[] {
  return text
    .toLowerCase()
    .split(/\s+/)
    .map((t) => t.replace(/^\d+[.)]?/, ""))
    .filter(Boolean);
}

export async function wordsToSeed(text: string): Promise<string> {
  const list = tokens(text);
  if (list.length !== PHRASE_WORDS) {
    throw new SelfsealError("phrase-length", String(list.length));
  }
  const bytes: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const w of list) {
    const i = INDEX.get(w);
    if (i === undefined) throw new SelfsealError("phrase-unknown-word", w);
    acc = (acc << 11) | i;
    bits += 11;
    while (bits >= 8) {
      bits -= 8;
      bytes.push((acc >> bits) & 0xff);
    }
    acc &= (1 << bits) - 1;
  }
  const entropy = new Uint8Array(bytes.slice(0, 32));
  if (bytes[32] !== (await checksumByte(entropy))) {
    throw new SelfsealError("phrase-checksum");
  }
  return toBase64Url(entropy);
}

/** What the restore field accepts: the 24 words, or the key itself (base64url, never has spaces). */
export async function keyFromInput(text: string): Promise<string> {
  const trimmed = text.trim();
  return /\s/.test(trimmed) ? wordsToSeed(trimmed) : trimmed;
}

/** Three distinct positions to ask back, in reading order. */
export function quizPositions(random: () => number, count = 3): number[] {
  const pool = Array.from({ length: PHRASE_WORDS }, (_, i) => i);
  const picks: number[] = [];
  while (picks.length < count) picks.push(pool.splice(Math.floor(random() * pool.length), 1)[0]);
  return picks.sort((a, b) => a - b);
}

/** The right word plus three other list words, shuffled. */
export function quizChoices(phrase: string[], at: number, random: () => number): string[] {
  const choices = new Set([phrase[at]]);
  while (choices.size < 4) choices.add(BIP39_ENGLISH[Math.floor(random() * BIP39_ENGLISH.length)]);
  const out = [...choices];
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}
