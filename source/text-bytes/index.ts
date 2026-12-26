const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

/**
 * Text as UTF-8 bytes.
 *
 * @example
 * textBytes("Olá"); // Uint8Array [79, 108, 195, 161]
 */
export function textBytes(text: string): Uint8Array {
  return encoder.encode(text);
}

/**
 * UTF-8 bytes as text; throws for bytes that aren't valid UTF-8.
 *
 * @example
 * bytesText(textBytes("Olá")); // "Olá"
 */
export function bytesText(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}
