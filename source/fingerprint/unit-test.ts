import { expect, test } from "vitest";
import { fingerprint } from "@sharadox/end-to-end-encryption-web-library/fingerprint";

test("8 groups of 4 hexadecimal characters, the same for the same keys, different otherwise", async () => {
  const keys = { encryptionPublicKey: new Uint8Array(32).fill(1), signingPublicKey: new Uint8Array(32).fill(2) };
  const one = await fingerprint(keys);
  expect(one).toMatch(/^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  expect(await fingerprint(keys)).toBe(one);
  expect(await fingerprint({ ...keys, signingPublicKey: new Uint8Array(32).fill(3) })).not.toBe(one);
  expect(
    await fingerprint({ encryptionPublicKey: keys.signingPublicKey, signingPublicKey: keys.encryptionPublicKey }),
  ).not.toBe(one);
});

test("a fixed vector, so the fingerprint shown never changes by accident", async () => {
  const keys = { encryptionPublicKey: new Uint8Array(32).fill(1), signingPublicKey: new Uint8Array(32).fill(2) };
  const input = new Uint8Array([
    ...new TextEncoder().encode("sharadox-e2e/v1|fingerprint"),
    ...keys.encryptionPublicKey,
    ...keys.signingPublicKey,
  ]);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input)).subarray(0, 16);
  const expected = [...digest]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase()
    .match(/..../g)!
    .join(" ");
  expect(await fingerprint(keys)).toBe(expected);
});
