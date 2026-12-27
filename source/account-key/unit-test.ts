import { expect, test } from "vitest";
import {
  createAccount,
  openAccount,
  replaceAccountKeypairs,
  rotateAccountKey,
  accountSigner,
} from "@sharadox/end-to-end-encryption-web-library/account-key";
import { decodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";

const accountId = "0190a1b2-0000-7000-8000-000000000001";

test("createAccount makes an account key, keypairs and the record the server keeps", async () => {
  const { account, record } = await createAccount({ accountId });
  expect(account.accountKey).toHaveLength(32);
  expect(account.generation).toBe(1);
  expect(record.generation).toBe(1);
  expect(decodeBase64Url(record.encryptionPublicKey)).toEqual(account.keypairs.encryption.publicKey);
  expect(decodeBase64Url(record.signingPublicKey)).toEqual(account.keypairs.signing.publicKey);
  expect(record.privateKeyCiphertext).toMatch(/^e2e1\.account-1\./);
  expect(JSON.stringify(record)).not.toContain(JSON.stringify([...account.accountKey]));
});

test("openAccount gives the same keys back with the account key", async () => {
  const { account, record } = await createAccount({ accountId });
  const opened = await openAccount({ record, accountKey: account.accountKey, accountId });
  expect(opened).toEqual(account);
});

test("openAccount refuses a wrong account key, another account and another generation", async () => {
  const { account, record } = await createAccount({ accountId });
  await expect(openAccount({ record, accountKey: new Uint8Array(32), accountId })).rejects.toThrow(DecryptionError);
  await expect(openAccount({ record, accountKey: account.accountKey, accountId: "other" })).rejects.toThrow(
    DecryptionError,
  );
  await expect(
    openAccount({ record: { ...record, generation: 2 }, accountKey: account.accountKey, accountId }),
  ).rejects.toThrow(DecryptionError);
});

test("openAccount refuses a record whose public keys the server swapped", async () => {
  const { account, record } = await createAccount({ accountId });
  const intruder = await createKeypairs();
  const swapped = { ...record, encryptionPublicKey: Buffer.from(intruder.encryption.publicKey).toString("base64url") };
  await expect(openAccount({ record: swapped, accountKey: account.accountKey, accountId })).rejects.toThrow(
    "the public keys don't match the private keys",
  );
  const swappedSigning = { ...record, signingPublicKey: Buffer.from(intruder.signing.publicKey).toString("base64url") };
  await expect(openAccount({ record: swappedSigning, accountKey: account.accountKey, accountId })).rejects.toThrow(
    "the public keys don't match the private keys",
  );
});

test("rotateAccountKey keeps the keypairs under a new account key; the old key no longer opens the new record", async () => {
  const { account, record } = await createAccount({ accountId });
  const rotated = await rotateAccountKey(account);
  expect(rotated.account.accountKey).not.toEqual(account.accountKey);
  expect(rotated.account.keypairs).toEqual(account.keypairs);
  expect(rotated.record.encryptionPublicKey).toBe(record.encryptionPublicKey);
  await expect(openAccount({ record: rotated.record, accountKey: account.accountKey, accountId })).rejects.toThrow(
    DecryptionError,
  );
  expect(await openAccount({ record: rotated.record, accountKey: rotated.account.accountKey, accountId })).toEqual(
    rotated.account,
  );
});

test("replaceAccountKeypairs makes the next generation with new keypairs", async () => {
  const { account } = await createAccount({ accountId });
  const next = await replaceAccountKeypairs(account);
  expect(next.account.generation).toBe(2);
  expect(next.record.generation).toBe(2);
  expect(next.account.keypairs.encryption.publicKey).not.toEqual(account.keypairs.encryption.publicKey);
  expect(next.account.accountKey).toEqual(account.accountKey);
  expect(await openAccount({ record: next.record, accountKey: account.accountKey, accountId })).toEqual(next.account);
});

test("accountSigner gives what signing needs", async () => {
  const { account } = await createAccount({ accountId });
  expect(accountSigner(account)).toEqual({
    signingPublicKey: account.keypairs.signing.publicKey,
    signingPrivateKey: account.keypairs.signing.privateKey,
  });
});
