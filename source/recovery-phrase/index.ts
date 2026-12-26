import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { deriveKey } from "@sharadox/end-to-end-encryption-web-library/key-derive";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import { decryptSymmetric, encryptSymmetric } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";
import { textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

const WORD_COUNT = 24;
const PURPOSE = "account-key-recovery-wrap";

/**
 * A new recovery phrase: 24 words of the BIP39 English list, from 256 random bits (with its checksum). Show it once;
 * it is the last way into the data.
 *
 * @example
 * const phrase = createRecoveryPhrase(); // "legal winner thank year …"
 */
export function createRecoveryPhrase(): string {
  return entropyToMnemonic(randomBytes(32), wordlist);
}

/**
 * A phrase as typed, made canonical: lowercase, single spaces, no spaces around.
 *
 * @example
 * normalizeRecoveryPhrase("  Legal  WINNER\n…"); // "legal winner …"
 */
export function normalizeRecoveryPhrase(phrase: string): string {
  return phrase.normalize("NFKD").toLowerCase().trim().split(/\s+/).join(" ");
}

/**
 * Whether a phrase is a valid 24-word recovery phrase (known words, right checksum).
 *
 * @example
 * if (!checkRecoveryPhrase(typed)) showError();
 */
export function checkRecoveryPhrase(phrase: string): boolean {
  const normalized = normalizeRecoveryPhrase(phrase);
  return normalized.split(" ").length === WORD_COUNT && validateMnemonic(normalized, wordlist);
}

/**
 * The recovery key: HKDF-SHA-256 of the phrase's 256-bit entropy. Throws for an invalid phrase.
 *
 * @example
 * const key = await recoveryPhraseKey(phrase);
 */
export async function recoveryPhraseKey(phrase: string): Promise<Uint8Array> {
  if (!checkRecoveryPhrase(phrase)) throw new Error("not a valid recovery phrase");
  const entropy = mnemonicToEntropy(normalizeRecoveryPhrase(phrase), wordlist);
  return deriveKey({ input: entropy, salt: textBytes("sharadox/recovery"), info: "sharadox/recovery-wrap/v1" });
}

/**
 * Wraps the account key with the recovery phrase, for the server to keep.
 *
 * @example
 * const wrappedKey = await wrapAccountKeyWithRecoveryPhrase({ accountKey: account.accountKey, phrase, accountId });
 */
export async function wrapAccountKeyWithRecoveryPhrase({
  accountKey,
  phrase,
  accountId,
}: {
  accountKey: Uint8Array;
  phrase: string;
  accountId: string;
}): Promise<string> {
  const key = await recoveryPhraseKey(phrase);
  return encryptSymmetric({
    key,
    keyIdentifier: "recovery",
    plaintext: accountKey,
    purpose: PURPOSE,
    context: [accountId],
  });
}

/**
 * Opens the account key with the recovery phrase; `DecryptionError` for another phrase or account.
 *
 * @example
 * const accountKey = await unwrapAccountKeyWithRecoveryPhrase({ wrappedKey, phrase, accountId });
 */
export async function unwrapAccountKeyWithRecoveryPhrase({
  wrappedKey,
  phrase,
  accountId,
}: {
  wrappedKey: string;
  phrase: string;
  accountId: string;
}): Promise<Uint8Array> {
  const key = await recoveryPhraseKey(phrase);
  return decryptSymmetric({ key, sealed: wrappedKey, purpose: PURPOSE, context: [accountId] });
}
