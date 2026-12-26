import { expect, test } from "vitest";
import { deriveKey } from "@sharadox/end-to-end-encryption-web-library/key-derive";

const hex = (text: string) => Uint8Array.from(text.match(/../g)!.map((pair) => Number.parseInt(pair, 16)));

test("matches RFC 5869 test case 1 (HKDF-SHA-256)", async () => {
  const output = await deriveKey({
    input: hex("0b".repeat(22)),
    salt: hex("000102030405060708090a0b0c"),
    info: hex("f0f1f2f3f4f5f6f7f8f9"),
    length: 42,
  });
  expect(output).toEqual(hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
});

test("matches RFC 5869 test case 3 (no salt, no info) and gives 32 bytes by default", async () => {
  const output = await deriveKey({ input: hex("0b".repeat(22)), salt: new Uint8Array(), info: "" });
  expect(output).toEqual(hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"));
});

test("a different purpose gives a different key", async () => {
  const input = new Uint8Array(32).fill(7);
  const one = await deriveKey({ input, salt: new Uint8Array(), info: "one" });
  const two = await deriveKey({ input, salt: new Uint8Array(), info: "two" });
  expect(one).not.toEqual(two);
});
