import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import type { SignInput, VerifyInput } from "@sharadox/end-to-end-encryption-web-library/signature/type";
import { textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

/**
 * The bytes a signature covers: the format, the purpose and the fields, as a JSON array, so fields can't run into
 * each other.
 *
 * @example
 * signedMessage("folder-key-wrap", [folderId, "1"]);
 */
export function signedMessage(purpose: string, fields: string[]): Uint8Array {
  return textBytes(JSON.stringify(["sharadox-e2e/v1", purpose, ...fields]));
}

/**
 * Signs with Ed25519 (WebCrypto); the signature is base64url.
 *
 * @example
 * const signature = await signMessage({ privateKey, purpose: "item-content", fields: [itemId, contentCiphertext] });
 */
export async function signMessage({ privateKey, purpose, fields }: SignInput): Promise<string> {
  const subtle = cryptoProvider().subtle;
  const key = await subtle.importKey("pkcs8", privateKey as BufferSource, { name: "Ed25519" }, false, ["sign"]);
  const signature = await subtle.sign({ name: "Ed25519" }, key, signedMessage(purpose, fields) as BufferSource);
  return encodeBase64Url(new Uint8Array(signature));
}

/**
 * Checks an Ed25519 signature; false for a wrong signer, purpose or field, and for anything malformed.
 *
 * @example
 * if (!(await verifyMessage({ publicKey, signature, purpose: "item-content", fields }))) throw new Error("forged");
 */
export async function verifyMessage({ publicKey, signature, purpose, fields }: VerifyInput): Promise<boolean> {
  try {
    const subtle = cryptoProvider().subtle;
    const key = await subtle.importKey("raw", publicKey as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    const bytes = decodeBase64Url(signature);
    return await subtle.verify(
      { name: "Ed25519" },
      key,
      bytes as BufferSource,
      signedMessage(purpose, fields) as BufferSource,
    );
  } catch {
    return false;
  }
}
