import { createCipheriv } from "node:crypto";
import { expect, test } from "vitest";
import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import {
  associatedData,
  decryptSymmetric,
  encryptSymmetric,
  readSealedKeyIdentifier,
} from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";
import { textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

const hex = (text: string) => Uint8Array.from(text.match(/../g)!.map((pair) => Number.parseInt(pair, 16)));
const key = new Uint8Array(32).fill(1);
const place = { purpose: "item-content", context: ["folder-1", "item-1"] };

test("the NIST AES-256-GCM vector (test case 16 of the GCM specification) holds for the WebCrypto calls we use", async () => {
  const nistKey = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
  const nonce = hex("cafebabefacedbaddecaf888");
  const plaintext = hex(
    "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
  );
  const data = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
  const subtleKey = await crypto.subtle.importKey("raw", nistKey, "AES-GCM", false, ["encrypt"]);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: data }, subtleKey, plaintext),
  );
  expect(sealed.subarray(-16)).toEqual(hex("76fc6ece0f4e1768cddf8853bb2d551b"));
});

test("associatedData binds the format, the purpose and the place", () => {
  expect(new TextDecoder().decode(associatedData(place))).toBe(
    '["sharadox-e2e/v1","item-content","folder-1","item-1"]',
  );
});

test("encrypts to e2e1.<key identifier>.<nonce>.<ciphertext> and opens it again", async () => {
  const sealed = await encryptSymmetric({ key, keyIdentifier: "folder-3", plaintext: textBytes("secret"), ...place });
  expect(sealed).toMatch(/^e2e1\.folder-3\.[\w-]{16}\.[\w-]+$/);
  expect(readSealedKeyIdentifier(sealed)).toBe("folder-3");
  expect(new TextDecoder().decode(await decryptSymmetric({ key, sealed, ...place }))).toBe("secret");
});

test("a fresh nonce every time", async () => {
  const one = await encryptSymmetric({ key, keyIdentifier: "k", plaintext: textBytes("same"), ...place });
  const two = await encryptSymmetric({ key, keyIdentifier: "k", plaintext: textBytes("same"), ...place });
  expect(one).not.toBe(two);
});

test("opens a value sealed independently with node:crypto (a fixed vector of the format)", async () => {
  const nonce = new Uint8Array(12).fill(9);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(associatedData(place));
  const body = Buffer.concat([cipher.update("known plaintext"), cipher.final(), cipher.getAuthTag()]);
  const sealed = `e2e1.k.${encodeBase64Url(nonce)}.${encodeBase64Url(body)}`;
  expect(new TextDecoder().decode(await decryptSymmetric({ key, sealed, ...place }))).toBe("known plaintext");
});

test("accepts a CryptoKey (a non-extractable device key)", async () => {
  const deviceKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const sealed = await encryptSymmetric({
    key: deviceKey,
    keyIdentifier: "device",
    plaintext: textBytes("x"),
    ...place,
  });
  expect(await decryptSymmetric({ key: deviceKey, sealed, ...place })).toEqual(textBytes("x"));
});

test("refuses a wrong key, a changed byte anywhere, and another place", async () => {
  const sealed = await encryptSymmetric({ key, keyIdentifier: "k", plaintext: textBytes("secret"), ...place });
  await expect(decryptSymmetric({ key: new Uint8Array(32).fill(2), sealed, ...place })).rejects.toThrow(
    DecryptionError,
  );
  await expect(decryptSymmetric({ key, sealed, purpose: "item-key", context: place.context })).rejects.toThrow(
    DecryptionError,
  );
  await expect(
    decryptSymmetric({ key, sealed, purpose: place.purpose, context: ["folder-1", "item-2"] }),
  ).rejects.toThrow(DecryptionError);
  const [version, identifier, nonce, body] = sealed.split(".") as [string, string, string, string];
  const bodyBytes = decodeBase64Url(body);
  for (let index = 0; index < bodyBytes.length; index += 1) {
    const changed = bodyBytes.slice();
    changed[index]! ^= 1;
    const tampered = [version, identifier, nonce, encodeBase64Url(changed)].join(".");
    await expect(decryptSymmetric({ key, sealed: tampered, ...place })).rejects.toThrow(DecryptionError);
  }
  const nonceBytes = decodeBase64Url(nonce);
  nonceBytes[0]! ^= 1;
  await expect(
    decryptSymmetric({ key, sealed: [version, identifier, encodeBase64Url(nonceBytes), body].join("."), ...place }),
  ).rejects.toThrow(DecryptionError);
});

test("refuses unknown formats, bad key identifiers and keys of the wrong size", async () => {
  await expect(decryptSymmetric({ key, sealed: "e2e2.k.AAAAAAAAAAAAAAAA.AAAA", ...place })).rejects.toThrow(
    "unknown encrypted format",
  );
  await expect(decryptSymmetric({ key, sealed: "e2e1.k.AAAA", ...place })).rejects.toThrow("unknown encrypted format");
  await expect(decryptSymmetric({ key, sealed: "e2e1.k.AAAA.AAAAAAAAAAAAAAAAAAAAAA", ...place })).rejects.toThrow(
    "unknown encrypted format",
  );
  await expect(decryptSymmetric({ key, sealed: "e2e1.k.AAAAAAAAAAAAAAAA.AAAA", ...place })).rejects.toThrow(
    "unknown encrypted format",
  );
  expect(() => readSealedKeyIdentifier("nonsense")).toThrow("unknown encrypted format");
  await expect(
    encryptSymmetric({ key, keyIdentifier: "has.dot", plaintext: new Uint8Array(), ...place }),
  ).rejects.toThrow("key identifier");
  await expect(
    encryptSymmetric({ key: new Uint8Array(16), keyIdentifier: "k", plaintext: new Uint8Array(), ...place }),
  ).rejects.toThrow("a key must be 32 bytes");
});
