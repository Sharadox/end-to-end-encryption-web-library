const PATTERN = /^[A-Za-z0-9_-]*$/;

/**
 * Bytes as base64url text without padding (RFC 4648 §5), the encoding of every key, nonce and ciphertext this
 * library sends or stores.
 *
 * @example
 * encodeBase64Url(new Uint8Array([0xfb, 0xff])); // "-_8"
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/**
 * Base64url text (no padding) back to bytes. Refuses anything else, including text with padding, the standard
 * alphabet, or unused bits set, so every value has exactly one encoding.
 *
 * @example
 * decodeBase64Url("-_8"); // Uint8Array [251, 255]
 */
export function decodeBase64Url(text: string): Uint8Array {
  if (!PATTERN.test(text) || text.length % 4 === 1) throw new Error("not base64url");
  const binary = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (encodeBase64Url(bytes) !== text) throw new Error("not base64url");
  return bytes;
}
