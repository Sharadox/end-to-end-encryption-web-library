import { afterEach, expect, test } from "vitest";
import { cryptoProvider, setCryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";

afterEach(() => setCryptoProvider(undefined));

test("cryptoProvider gives the platform's WebCrypto by default", () => {
  expect(cryptoProvider()).toBe(globalThis.crypto);
});

test("setCryptoProvider replaces it (a mobile app's own implementation)", () => {
  const own = {
    subtle: globalThis.crypto.subtle,
    getRandomValues: globalThis.crypto.getRandomValues,
  } as unknown as Crypto;
  setCryptoProvider(own);
  expect(cryptoProvider()).toBe(own);
});

test("cryptoProvider refuses a platform without WebCrypto", () => {
  setCryptoProvider({} as Crypto);
  expect(() => cryptoProvider()).toThrow("no WebCrypto");
});
