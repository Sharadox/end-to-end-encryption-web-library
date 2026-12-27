import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import type { KeyDeriveInput } from "@sharadox/end-to-end-encryption-web-library/key-derive/type";
import { textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

/**
 * Derives a key with HKDF-SHA-256 (RFC 5869) through WebCrypto: a separate key for each purpose from one secret.
 *
 * @example
 * const key = await deriveKey({ input: prfOutput, salt, info: "sharadox/passkey-wrap/v1" });
 */
export async function deriveKey({ input, salt, info, length = 32 }: KeyDeriveInput): Promise<Uint8Array> {
  const subtle = cryptoProvider().subtle;
  const material = await subtle.importKey("raw", input as BufferSource, "HKDF", false, ["deriveBits"]);
  const infoBytes = typeof info === "string" ? textBytes(info) : info;
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: infoBytes as BufferSource },
    material,
    length * 8,
  );
  return new Uint8Array(bits);
}
