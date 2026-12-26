import { expect, test } from "vitest";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";

test("says what failed without saying anything about the data", () => {
  const error = new DecryptionError();
  expect(error).toBeInstanceOf(Error);
  expect(error.name).toBe("DecryptionError");
  expect(error.message).toBe("could not decrypt: a wrong key, changed data, or data moved from another place");
});
