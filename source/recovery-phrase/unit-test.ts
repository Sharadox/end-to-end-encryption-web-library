import { hkdfSync } from "node:crypto";
import { expect, test } from "vitest";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import {
  checkRecoveryPhrase,
  createRecoveryPhrase,
  normalizeRecoveryPhrase,
  recoveryPhraseKey,
  unwrapAccountKeyWithRecoveryPhrase,
  wrapAccountKeyWithRecoveryPhrase,
} from "@sharadox/end-to-end-encryption-web-library/recovery-phrase";

const ZERO_PHRASE = `${"abandon ".repeat(23)}art`;
const LEGAL_PHRASE =
  "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";

test("makes 24 BIP39 words, valid, different every time", () => {
  const phrase = createRecoveryPhrase();
  expect(phrase.split(" ")).toHaveLength(24);
  expect(checkRecoveryPhrase(phrase)).toBe(true);
  expect(createRecoveryPhrase()).not.toBe(phrase);
});

test("the Trezor BIP39 vectors (256-bit entropy) are valid phrases", () => {
  expect(checkRecoveryPhrase(ZERO_PHRASE)).toBe(true);
  expect(checkRecoveryPhrase(LEGAL_PHRASE)).toBe(true);
});

test("refuses a wrong checksum, an unknown word, and fewer than 24 words", () => {
  expect(checkRecoveryPhrase(`${"abandon ".repeat(23)}abandon`)).toBe(false);
  expect(checkRecoveryPhrase(`${"abandon ".repeat(23)}sharadox`)).toBe(false);
  expect(checkRecoveryPhrase(`${"abandon ".repeat(11)}about`)).toBe(false);
});

test("normalizes what a person types: case, spaces, line breaks", () => {
  expect(normalizeRecoveryPhrase(`  ABANDON\n${"abandon  ".repeat(22)}Art `)).toBe(ZERO_PHRASE);
  expect(checkRecoveryPhrase(`  ABANDON\n${"abandon  ".repeat(22)}Art `)).toBe(true);
});

test("the recovery key is HKDF of the phrase's entropy (a fixed vector, computed independently)", async () => {
  const expected = new Uint8Array(
    hkdfSync("sha256", new Uint8Array(32), "sharadox/recovery", "sharadox/recovery-wrap/v1", 32),
  );
  expect(await recoveryPhraseKey(ZERO_PHRASE)).toEqual(expected);
  await expect(recoveryPhraseKey("not a phrase")).rejects.toThrow("not a valid recovery phrase");
});

test("wraps the account key; only the same phrase, for the same account, opens it", async () => {
  const accountKey = new Uint8Array(32).fill(4);
  const phrase = createRecoveryPhrase();
  const wrappedKey = await wrapAccountKeyWithRecoveryPhrase({ accountKey, phrase, accountId: "a" });
  expect(wrappedKey).toMatch(/^e2e1\.recovery\./);
  expect(
    await unwrapAccountKeyWithRecoveryPhrase({ wrappedKey, phrase: phrase.toUpperCase(), accountId: "a" }),
  ).toEqual(accountKey);
  await expect(unwrapAccountKeyWithRecoveryPhrase({ wrappedKey, phrase: ZERO_PHRASE, accountId: "a" })).rejects.toThrow(
    DecryptionError,
  );
  await expect(unwrapAccountKeyWithRecoveryPhrase({ wrappedKey, phrase, accountId: "b" })).rejects.toThrow(
    DecryptionError,
  );
});
