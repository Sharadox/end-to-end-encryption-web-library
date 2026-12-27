import { hkdfSync } from "node:crypto";
import { expect, test } from "vitest";
import { decodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import { decryptSymmetric } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";
import {
  PASSKEY_PRF_INPUT,
  unwrapAccountKeyWithPasskey,
  wrapAccountKeyWithPasskey,
} from "@sharadox/end-to-end-encryption-web-library/passkey-key";

test("PASSKEY_PRF_INPUT is SHA-256 of sharadox-account-key-v1", async () => {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode("sharadox-account-key-v1")),
  );
  expect(PASSKEY_PRF_INPUT).toEqual(digest);
});

test("wraps the account key under a key derived from the PRF output and a random salt", async () => {
  const accountKey = new Uint8Array(32).fill(8);
  const prfOutput = new Uint8Array(32).fill(3);
  const wrap = await wrapAccountKeyWithPasskey({ accountKey, prfOutput, accountId: "a", passkeyId: "p" });
  expect(decodeBase64Url(wrap.salt)).toHaveLength(32);
  const expectedKey = new Uint8Array(
    hkdfSync("sha256", prfOutput, decodeBase64Url(wrap.salt), "sharadox/passkey-wrap/v1", 32),
  );
  expect(
    await decryptSymmetric({
      key: expectedKey,
      sealed: wrap.wrappedKey,
      purpose: "account-key-passkey-wrap",
      context: ["a", "p"],
    }),
  ).toEqual(accountKey);
  expect(await unwrapAccountKeyWithPasskey({ ...wrap, prfOutput, accountId: "a", passkeyId: "p" })).toEqual(accountKey);
  const again = await wrapAccountKeyWithPasskey({ accountKey, prfOutput, accountId: "a", passkeyId: "p" });
  expect(again.salt).not.toBe(wrap.salt);
});

test("refuses another passkey's PRF output, another passkey or account, and a PRF output of the wrong size", async () => {
  const accountKey = new Uint8Array(32).fill(8);
  const prfOutput = new Uint8Array(32).fill(3);
  const wrap = await wrapAccountKeyWithPasskey({ accountKey, prfOutput, accountId: "a", passkeyId: "p" });
  await expect(
    unwrapAccountKeyWithPasskey({ ...wrap, prfOutput: new Uint8Array(32).fill(4), accountId: "a", passkeyId: "p" }),
  ).rejects.toThrow(DecryptionError);
  await expect(unwrapAccountKeyWithPasskey({ ...wrap, prfOutput, accountId: "a", passkeyId: "q" })).rejects.toThrow(
    DecryptionError,
  );
  await expect(unwrapAccountKeyWithPasskey({ ...wrap, prfOutput, accountId: "b", passkeyId: "p" })).rejects.toThrow(
    DecryptionError,
  );
  await expect(
    wrapAccountKeyWithPasskey({ accountKey, prfOutput: new Uint8Array(16), accountId: "a", passkeyId: "p" }),
  ).rejects.toThrow("a PRF output must be 32 bytes");
});
