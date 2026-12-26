import { expect, test } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";

test("encodes bytes as base64url without padding", () => {
  expect(encodeBase64Url(new Uint8Array([]))).toBe("");
  expect(encodeBase64Url(new Uint8Array([0xfb, 0xff]))).toBe("-_8");
  expect(encodeBase64Url(new TextEncoder().encode("foobar"))).toBe("Zm9vYmFy");
});

test("decodes what it encodes, for every length", () => {
  for (let length = 0; length < 70; length += 1) {
    const bytes = Uint8Array.from({ length }, (_, index) => (index * 37 + 11) % 256);
    expect(decodeBase64Url(encodeBase64Url(bytes))).toEqual(bytes);
  }
});

test("refuses padding, other alphabets and non-canonical text", () => {
  expect(() => decodeBase64Url("Zm8=")).toThrow("not base64url");
  expect(() => decodeBase64Url("+/8")).toThrow("not base64url");
  expect(() => decodeBase64Url("Zm8")).not.toThrow();
  expect(() => decodeBase64Url("Zm9")).toThrow("not base64url");
  expect(() => decodeBase64Url("Zm-")).toThrow("not base64url");
  expect(() => decodeBase64Url("Z")).toThrow("not base64url");
});
