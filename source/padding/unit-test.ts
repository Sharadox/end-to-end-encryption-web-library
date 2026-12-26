import { expect, test } from "vitest";
import { pad, unpad } from "@sharadox/end-to-end-encryption-web-library/padding";

test("pads to 256 bytes at least, then to the next power of two", () => {
  expect(pad(new Uint8Array(0))).toHaveLength(256);
  expect(pad(new Uint8Array(252))).toHaveLength(256);
  expect(pad(new Uint8Array(253))).toHaveLength(512);
  expect(pad(new Uint8Array(1000))).toHaveLength(1024);
});

test("unpad gives the original bytes back", () => {
  for (const length of [0, 1, 252, 253, 4000]) {
    const bytes = Uint8Array.from({ length }, (_, index) => index % 251);
    expect(unpad(pad(bytes))).toEqual(bytes);
  }
});

test("unpad refuses a wrong length or padding that isn't zeros", () => {
  const padded = pad(new Uint8Array([1, 2, 3]));
  const tooLong = padded.slice();
  tooLong[3] = 255;
  expect(() => unpad(tooLong)).toThrow("bad padding");
  const dirty = padded.slice();
  dirty[200] = 1;
  expect(() => unpad(dirty)).toThrow("bad padding");
  expect(() => unpad(new Uint8Array(2))).toThrow("bad padding");
});
