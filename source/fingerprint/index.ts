import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import type { FingerprintInput } from "@sharadox/end-to-end-encryption-web-library/fingerprint/type";
import { textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

/**
 * A short, readable fingerprint of an account's public keys (the first 16 bytes of SHA-256, as 8 groups of 4
 * hexadecimal characters), for two people to compare before sharing, so the server can't swap a key unnoticed.
 *
 * @example
 * await fingerprint({ encryptionPublicKey, signingPublicKey }); // "3F2A 91C0 …"
 */
export async function fingerprint({ encryptionPublicKey, signingPublicKey }: FingerprintInput): Promise<string> {
  const input = new Uint8Array([
    ...textBytes("sharadox-e2e/v1|fingerprint"),
    ...encryptionPublicKey,
    ...signingPublicKey,
  ]);
  const digest = new Uint8Array(await cryptoProvider().subtle.digest("SHA-256", input as BufferSource)).subarray(0, 16);
  const hexadecimal = [...digest]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  return hexadecimal.match(/.{4}/g)!.join(" ");
}
