import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import type { DevicePlace, DeviceWrap } from "@sharadox/end-to-end-encryption-web-library/device-key/type";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import { decryptSymmetric, encryptSymmetric } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";
import { bytesText, textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

const INNER = "account-key-device-share";
const OUTER = "account-key-device";

/**
 * A new device key: AES-256-GCM, non-extractable, so no script can read it out; kept in the device store.
 *
 * @example
 * const deviceKey = await createDeviceKey();
 */
export async function createDeviceKey(): Promise<CryptoKey> {
  return cryptoProvider().subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

/**
 * Keeps this device unlocked: wraps the account key inside with a random share (sent to the server, kept for this
 * Access only) and outside with the device key. Opening needs both, so a copied device is useless once its Access is
 * deleted, and the server alone has only half.
 *
 * @example
 * const { share, wrappedKey } = await wrapAccountKeyForDevice({ accountKey, deviceKey, accountId, accessId });
 */
export async function wrapAccountKeyForDevice({
  accountKey,
  deviceKey,
  ...place
}: DevicePlace & { accountKey: Uint8Array; deviceKey: CryptoKey }): Promise<DeviceWrap> {
  const share = randomBytes(32);
  const context = [place.accountId, place.accessId];
  const inner = await encryptSymmetric({
    key: share,
    keyIdentifier: "share",
    plaintext: accountKey,
    purpose: INNER,
    context,
  });
  const wrappedKey = await encryptSymmetric({
    key: deviceKey,
    keyIdentifier: "device",
    plaintext: textBytes(inner),
    purpose: OUTER,
    context,
  });
  return { share: encodeBase64Url(share), wrappedKey };
}

/**
 * Opens the account key on this device with its device key and the share the server gave this Access.
 *
 * @example
 * const accountKey = await unwrapAccountKeyOnDevice({ wrappedKey, share, deviceKey, accountId, accessId });
 */
export async function unwrapAccountKeyOnDevice({
  wrappedKey,
  share,
  deviceKey,
  ...place
}: DevicePlace & DeviceWrap & { deviceKey: CryptoKey }): Promise<Uint8Array> {
  const context = [place.accountId, place.accessId];
  const inner = bytesText(await decryptSymmetric({ key: deviceKey, sealed: wrappedKey, purpose: OUTER, context }));
  return decryptSymmetric({ key: decodeBase64Url(share), sealed: inner, purpose: INNER, context });
}
