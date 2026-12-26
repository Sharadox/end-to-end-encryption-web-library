import { expect, test } from "vitest";
import { createAccount, accountSigner } from "@sharadox/end-to-end-encryption-web-library/account-key";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import {
  createFolderKey,
  folderMember,
  openFolderKey,
  wrapFolderKey,
} from "@sharadox/end-to-end-encryption-web-library/folder-key";
import { SignatureError } from "@sharadox/end-to-end-encryption-web-library/signature-error";

const folderId = "folder-1";

const setUp = async () => {
  const owner = (await createAccount({ accountId: "owner" })).account;
  const member = (await createAccount({ accountId: "member" })).account;
  return { owner, member };
};

test("createFolderKey gives 32 random bytes", () => {
  expect(createFolderKey()).toHaveLength(32);
  expect(createFolderKey()).not.toEqual(createFolderKey());
});

test("folderMember describes an account as a member", async () => {
  const { member } = await setUp();
  expect(folderMember(member)).toEqual({
    kind: "account",
    identifier: "member",
    encryptionPublicKey: member.keypairs.encryption.publicKey,
    encryptionPrivateKey: member.keypairs.encryption.privateKey,
  });
});

test("the owner wraps the folder key to a member, signed; the member opens it after checking the signature", async () => {
  const { owner, member } = await setUp();
  const folderKey = createFolderKey();
  const wrap = await wrapFolderKey({
    folderKey,
    folderId,
    generation: 1,
    member: folderMember(member),
    signer: accountSigner(owner),
  });
  const opened = await openFolderKey({
    wrap,
    folderId,
    generation: 1,
    member: folderMember(member),
    signerPublicKey: owner.keypairs.signing.publicKey,
  });
  expect(opened).toEqual(folderKey);
});

test("refuses a wrap signed by someone else, moved to another folder or generation, or opened by another account", async () => {
  const { owner, member } = await setUp();
  const intruder = (await createAccount({ accountId: "intruder" })).account;
  const folderKey = createFolderKey();
  const wrap = await wrapFolderKey({
    folderKey,
    folderId,
    generation: 1,
    member: folderMember(member),
    signer: accountSigner(owner),
  });
  const base = {
    wrap,
    folderId,
    generation: 1,
    member: folderMember(member),
    signerPublicKey: owner.keypairs.signing.publicKey,
  };
  await expect(openFolderKey({ ...base, signerPublicKey: intruder.keypairs.signing.publicKey })).rejects.toThrow(
    SignatureError,
  );
  await expect(openFolderKey({ ...base, folderId: "folder-2" })).rejects.toThrow(SignatureError);
  await expect(openFolderKey({ ...base, generation: 2 })).rejects.toThrow(SignatureError);
  await expect(
    openFolderKey({
      ...base,
      wrap: { ...wrap, signature: wrap.signature.replace(/^./, (c) => (c === "A" ? "B" : "A")) },
    }),
  ).rejects.toThrow(SignatureError);
  const forged = await wrapFolderKey({
    folderKey: createFolderKey(),
    folderId,
    generation: 1,
    member: folderMember(member),
    signer: accountSigner(intruder),
  });
  await expect(openFolderKey({ ...base, wrap: forged })).rejects.toThrow(SignatureError);
  const stolen = {
    ...folderMember(intruder),
    identifier: "member",
    encryptionPublicKey: member.keypairs.encryption.publicKey,
  };
  await expect(openFolderKey({ ...base, member: stolen })).rejects.toThrow(DecryptionError);
});

test("an agent's Access is a member like an account", async () => {
  const { owner } = await setUp();
  const agent = (await createAccount({ accountId: "access-1" })).account.keypairs;
  const member = {
    kind: "access" as const,
    identifier: "access-1",
    encryptionPublicKey: agent.encryption.publicKey,
    encryptionPrivateKey: agent.encryption.privateKey,
  };
  const folderKey = createFolderKey();
  const wrap = await wrapFolderKey({ folderKey, folderId, generation: 3, member, signer: accountSigner(owner) });
  expect(
    await openFolderKey({ wrap, folderId, generation: 3, member, signerPublicKey: owner.keypairs.signing.publicKey }),
  ).toEqual(folderKey);
  await expect(
    openFolderKey({
      wrap,
      folderId,
      generation: 3,
      member: { ...member, kind: "account" },
      signerPublicKey: owner.keypairs.signing.publicKey,
    }),
  ).rejects.toThrow(SignatureError);
});
