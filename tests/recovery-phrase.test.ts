import { describe, expect, test } from "bun:test";
import { BIP39_ENGLISH } from "../src/bip39-english.js";
import { generateSeed, seedToKeys, toBase64Url } from "../src/index.js";
import { keyFromInput, quizChoices, quizPositions, seedToWords, wordsToSeed } from "../src/recovery-phrase.js";

const seedOf = (byte: number) => toBase64Url(new Uint8Array(32).fill(byte));
const words = (s: string) => s.split(" ");
const codeOf = (p: Promise<unknown>) => p.then(() => null, (e) => e.code);

// Published BIP39 test vectors (256-bit entropy), so the phrase matches what wallets produce.
const VECTORS: [number, string][] = [
  [0x00, `${"abandon ".repeat(23)}art`],
  [0x7f, "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"],
  [0x80, "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"],
  [0xff, `${"zoo ".repeat(23)}vote`],
];

describe("recovery phrase", () => {
  test("the vendored wordlist is the full BIP39 English list", () => {
    expect(BIP39_ENGLISH.length).toBe(2048);
    expect(BIP39_ENGLISH[0]).toBe("abandon");
    expect(BIP39_ENGLISH[2047]).toBe("zoo");
  });

  for (const [byte, phrase] of VECTORS) {
    test(`a key of 0x${byte.toString(16)} bytes gives the standard 24 words`, async () => {
      expect(await seedToWords(seedOf(byte))).toEqual(words(phrase));
      expect(await wordsToSeed(phrase)).toBe(seedOf(byte));
    });
  }

  test("any key survives the round trip and still signs in as the same account", async () => {
    for (let i = 0; i < 5; i++) {
      const seed = generateSeed();
      const back = await wordsToSeed((await seedToWords(seed)).join(" "));
      expect(back).toBe(seed);
      expect((await seedToKeys(back)).publicKey).toBe((await seedToKeys(seed)).publicKey);
    }
  });

  test("case, extra spaces, line breaks and copied numbering are forgiven", async () => {
    const phrase = await seedToWords(seedOf(0x7f));
    const messy = phrase.map((w, i) => `${i + 1}. ${i % 2 ? w.toUpperCase() : w}`).join("\n  ");
    expect(await wordsToSeed(messy)).toBe(seedOf(0x7f));
  });

  test("a mistyped word is caught by name, not accepted as another account", async () => {
    const phrase = words(VECTORS[1][1]);
    phrase[4] = "wavy";
    const err = await wordsToSeed(phrase.join(" ")).catch((e) => e);
    expect(err.code).toBe("phrase-unknown-word");
    expect(err.detail).toBe("wavy");
  });

  test("two swapped words fail the checksum", async () => {
    const phrase = words(VECTORS[2][1]);
    [phrase[0], phrase[1]] = [phrase[1], phrase[0]];
    expect(await codeOf(wordsToSeed(phrase.join(" ")))).toBe("phrase-checksum");
  });

  test("a phrase that isn't 24 words is rejected", async () => {
    const err = await wordsToSeed("abandon ".repeat(11) + "about").catch((e) => e);
    expect(err.code).toBe("phrase-length");
    expect(err.detail).toBe("12");
  });

  test("restore input takes either the words or the key as-is", async () => {
    const seed = generateSeed();
    expect(await keyFromInput(`  ${seed}\n`)).toBe(seed);
    expect(await keyFromInput((await seedToWords(seed)).join(" "))).toBe(seed);
  });
});

describe("saved-it check", () => {
  const rng = (values: number[]) => {
    let i = 0;
    return () => values[i++ % values.length];
  };

  test("asks three different positions, in order", () => {
    const picks = quizPositions(rng([0.9, 0.9, 0.1, 0.5]));
    expect(picks.length).toBe(3);
    expect(new Set(picks).size).toBe(3);
    expect([...picks].sort((a, b) => a - b)).toEqual(picks);
  });

  test("offers four distinct choices, exactly one of them right", async () => {
    const phrase = await seedToWords(generateSeed());
    for (const at of [0, 11, 23]) {
      const choices = quizChoices(phrase, at, Math.random);
      expect(new Set(choices).size).toBe(4);
      expect(choices.filter((c) => c === phrase[at]).length).toBe(1);
    }
  });
});
