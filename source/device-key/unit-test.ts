import { expect, test } from "vitest";
import { decodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import {
  createDeviceKey,
  unwrapAccountKeyOnDevice,
  wrapAccountKeyForDevice,
} from "@sharadox/end-to-end-encryption-web-library/device-key";

const place = { accountId: "a", accessId: "access-1" };

test("the device key can't be exported", async () => {
  const deviceKey = await createDeviceKey();
  expect(deviceKey.extractable).toBe(false);
  await expect(crypto.subtle.exportKey("raw", deviceKey)).rejects.toThrow();
});

test("needs both halves: the device key here and the share the server keeps for this Access", async () => {
  const accountKey = new Uint8Array(32).fill(6);
  const deviceKey = await createDeviceKey();
  const { share, wrappedKey } = await wrapAccountKeyForDevice({ accountKey, deviceKey, ...place });
  expect(decodeBase64Url(share)).toHaveLength(32);
  expect(await unwrapAccountKeyOnDevice({ wrappedKey, share, deviceKey, ...place })).toEqual(accountKey);

  const otherShare = Buffer.from(new Uint8Array(32)).toString("base64url");
  await expect(unwrapAccountKeyOnDevice({ wrappedKey, share: otherShare, deviceKey, ...place })).rejects.toThrow(
    DecryptionError,
  );
  await expect(
    unwrapAccountKeyOnDevice({ wrappedKey, share, deviceKey: await createDeviceKey(), ...place }),
  ).rejects.toThrow(DecryptionError);
  await expect(
    unwrapAccountKeyOnDevice({ wrappedKey, share, deviceKey, accountId: "a", accessId: "access-2" }),
  ).rejects.toThrow(DecryptionError);
});

test("refuses a share of the wrong size", async () => {
  const deviceKey = await createDeviceKey();
  const { wrappedKey } = await wrapAccountKeyForDevice({ accountKey: new Uint8Array(32), deviceKey, ...place });
  await expect(unwrapAccountKeyOnDevice({ wrappedKey, share: "AAAA", deviceKey, ...place })).rejects.toThrow(
    "a key must be 32 bytes",
  );
});
