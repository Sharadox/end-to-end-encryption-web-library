import { expect, test } from "vitest";
import { bytesText, textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

test("turns text into UTF-8 and back", () => {
  expect(textBytes("Olá")).toEqual(new Uint8Array([0x4f, 0x6c, 0xc3, 0xa1]));
  expect(bytesText(textBytes("Olá · 🔒"))).toBe("Olá · 🔒");
});

test("refuses bytes that aren't UTF-8", () => {
  expect(() => bytesText(new Uint8Array([0xff]))).toThrow();
});
