import { expect, test } from "vitest";
import { createKeypairs, publicKeyFromPrivate } from "@sharadox/end-to-end-encryption-web-library/keypair-create";

test("makes an X25519 keypair for encryption and an Ed25519 keypair for signatures", async () => {
  const keypairs = await createKeypairs();
  expect(keypairs.encryption.publicKey).toHaveLength(32);
  expect(keypairs.signing.publicKey).toHaveLength(32);
  expect(keypairs.encryption.privateKey.length).toBeGreaterThan(32);
  expect(await publicKeyFromPrivate("encryption", keypairs.encryption.privateKey)).toEqual(
    keypairs.encryption.publicKey,
  );
  expect(await publicKeyFromPrivate("signing", keypairs.signing.privateKey)).toEqual(keypairs.signing.publicKey);
  expect((await createKeypairs()).encryption.publicKey).not.toEqual(keypairs.encryption.publicKey);
});

test("publicKeyFromPrivate refuses a key of the other kind", async () => {
  const keypairs = await createKeypairs();
  await expect(publicKeyFromPrivate("signing", keypairs.encryption.privateKey)).rejects.toThrow();
});
