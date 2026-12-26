import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { deriveKey } from "@sharadox/end-to-end-encryption-web-library/key-derive";
import type { PasskeyPlace, PasskeyWrap } from "@sharadox/end-to-end-encryption-web-library/passkey-key/type";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import { decryptSymmetric, encryptSymmetric } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";

const PURPOSE = "account-key-passkey-wrap";
const INFO = "sharadox/passkey-wrap/v1";

/**
 * The one input given to every passkey's PRF extension (SHA-256 of `sharadox-account-key-v1`), so a discoverable
 * sign-in can ask for it before anyone knows the account: `extensions: { prf: { eval: { first: PASSKEY_PRF_INPUT } } }`.
 *
 * @example
 * navigator.credentials.get({ publicKey: { ...options, extensions: { prf: { eval: { first: PASSKEY_PRF_INPUT } } } } });
 */
export const PASSKEY_PRF_INPUT: Uint8Array = new Uint8Array([
  239, 152, 153, 184, 183, 22, 101, 144, 239, 31, 191, 147, 118, 40, 31, 109, 246, 198, 73, 194, 51, 47, 66, 45, 253,
  103, 147, 176, 97, 121, 190, 54,
]);

const wrapKey = (prfOutput: Uint8Array, salt: Uint8Array) => {
  if (prfOutput.length !== 32) throw new Error("a PRF output must be 32 bytes");
  return deriveKey({ input: prfOutput, salt, info: INFO });
};

/**
 * Wraps the account key with a passkey's PRF output (HKDF with a fresh random salt, then AES-256-GCM), for the server
 * to keep beside that passkey.
 *
 * @example
 * const wrap = await wrapAccountKeyWithPasskey({ accountKey, prfOutput, accountId, passkeyId });
 */
export async function wrapAccountKeyWithPasskey({
  accountKey,
  prfOutput,
  ...place
}: PasskeyPlace & { accountKey: Uint8Array; prfOutput: Uint8Array }): Promise<PasskeyWrap> {
  const salt = randomBytes(32);
  const key = await wrapKey(prfOutput, salt);
  const wrappedKey = await encryptSymmetric({
    key,
    keyIdentifier: "passkey",
    plaintext: accountKey,
    purpose: PURPOSE,
    context: [place.accountId, place.passkeyId],
  });
  return { salt: encodeBase64Url(salt), wrappedKey };
}

/**
 * Opens the account key with the PRF output of the passkey just used to sign in; `DecryptionError` for another
 * passkey or account.
 *
 * @example
 * const accountKey = await unwrapAccountKeyWithPasskey({ ...wrap, prfOutput, accountId, passkeyId });
 */
export async function unwrapAccountKeyWithPasskey({
  salt,
  wrappedKey,
  prfOutput,
  ...place
}: PasskeyPlace & PasskeyWrap & { prfOutput: Uint8Array }): Promise<Uint8Array> {
  const key = await wrapKey(prfOutput, decodeBase64Url(salt));
  return decryptSymmetric({ key, sealed: wrappedKey, purpose: PURPOSE, context: [place.accountId, place.passkeyId] });
}
