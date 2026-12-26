let provider: Crypto | undefined;

/**
 * Sets the WebCrypto implementation every function of this library uses, for a platform whose global `crypto` is
 * missing or incomplete (a React Native app passes `react-native-quick-crypto`). `undefined` goes back to the global
 * one.
 *
 * @example
 * import { setCryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
 * setCryptoProvider(quickCrypto as unknown as Crypto);
 */
export function setCryptoProvider(crypto: Crypto | undefined): void {
  provider = crypto;
}

/**
 * The WebCrypto implementation in use: the one given to `setCryptoProvider`, otherwise `globalThis.crypto` (every
 * browser, Node, Deno, extension service workers). Throws when the platform has none.
 *
 * @example
 * const bytes = cryptoProvider().getRandomValues(new Uint8Array(32));
 */
export function cryptoProvider(): Crypto {
  const crypto = provider ?? globalThis.crypto;
  if (!crypto?.subtle) throw new Error("no WebCrypto here: pass one with setCryptoProvider");
  return crypto;
}
