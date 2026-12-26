import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";

/**
 * Cryptographically random bytes from the platform's WebCrypto (`getRandomValues`).
 *
 * @example
 * const key = randomBytes(32);
 */
export function randomBytes(length: number): Uint8Array {
  return cryptoProvider().getRandomValues(new Uint8Array(length));
}
