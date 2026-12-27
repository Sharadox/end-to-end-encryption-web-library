import { expect, test } from "vitest";
import { SignatureError } from "@sharadox/end-to-end-encryption-web-library/signature-error";

test("says a signature didn't check out", () => {
  const error = new SignatureError();
  expect(error).toBeInstanceOf(Error);
  expect(error.name).toBe("SignatureError");
  expect(error.message).toBe("the signature doesn't match a trusted signer");
});
