import { expect, test } from "vitest";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";

test("gives the asked number of random bytes, different each time", () => {
  expect(randomBytes(32)).toHaveLength(32);
  expect(randomBytes(32)).not.toEqual(randomBytes(32));
});
