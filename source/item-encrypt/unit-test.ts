import { expect, test } from "vitest";
import { accountSigner, createAccount } from "@sharadox/end-to-end-encryption-web-library/account-key";
import { encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import { createFolderKey } from "@sharadox/end-to-end-encryption-web-library/folder-key";
import { SignatureError } from "@sharadox/end-to-end-encryption-web-library/signature-error";
import {
  decryptFolderMetadata,
  decryptItem,
  encryptFolderMetadata,
  encryptItem,
  rewrapItemKey,
} from "@sharadox/end-to-end-encryption-web-library/item-encrypt";

const content = { version: 1, title: "Dentist", notes: "Bring the forms", guests: ["ana@example.com"] };

const setUp = async () => {
  const author = (await createAccount({ accountId: "author" })).account;
  const folderKey = createFolderKey();
  const trusted = encodeBase64Url(author.keypairs.signing.publicKey);
  const isTrustedSigner = (publicKey: string) => publicKey === trusted;
  const place = { folderId: "folder-1", folderKey, generation: 1, itemId: "item-1" };
  return { author, folderKey, isTrustedSigner, place };
};

test("encrypts an item's JSON under its own item key, signed by its author, and decrypts it", async () => {
  const { author, isTrustedSigner, place } = await setUp();
  const version = await encryptItem({ content, ...place, signer: accountSigner(author) });
  expect(version.contentCiphertext).toMatch(/^e2e1\.item\./);
  expect(version.wrappedKey).toMatch(/^e2e1\.folder-1\./);
  expect(JSON.stringify(version)).not.toContain("Dentist");
  expect(await decryptItem({ version, ...place, isTrustedSigner })).toEqual(content);
});

test("hides the size of the content to its padding bucket", async () => {
  const { author, place } = await setUp();
  const short = await encryptItem({ content: { a: "x" }, ...place, signer: accountSigner(author) });
  const longer = await encryptItem({ content: { a: "x".repeat(150) }, ...place, signer: accountSigner(author) });
  expect(short.contentCiphertext.length).toBe(longer.contentCiphertext.length);
});

test("refuses an author nobody trusts, a changed ciphertext, and a version moved to another item", async () => {
  const { author, isTrustedSigner, place } = await setUp();
  const version = await encryptItem({ content, ...place, signer: accountSigner(author) });
  await expect(decryptItem({ version, ...place, isTrustedSigner: () => false })).rejects.toThrow(SignatureError);
  const other = (await createAccount({ accountId: "other" })).account;
  await expect(
    decryptItem({
      version: { ...version, signingPublicKey: encodeBase64Url(other.keypairs.signing.publicKey) },
      ...place,
      isTrustedSigner: () => true,
    }),
  ).rejects.toThrow(SignatureError);
  await expect(decryptItem({ version, ...place, itemId: "item-2", isTrustedSigner })).rejects.toThrow();
  await expect(decryptItem({ version, ...place, folderKey: createFolderKey(), isTrustedSigner })).rejects.toThrow(
    DecryptionError,
  );
  const resigned = await encryptItem({ content, ...place, signer: accountSigner(author) });
  await expect(
    decryptItem({ version: { ...version, contentCiphertext: resigned.contentCiphertext }, ...place, isTrustedSigner }),
  ).rejects.toThrow(SignatureError);
});

test("a removed member's old folder key opens nothing after the rotation; members keep reading", async () => {
  const { author, isTrustedSigner, place } = await setUp();
  const version = await encryptItem({ content, ...place, signer: accountSigner(author) });
  const nextKey = createFolderKey();
  const next = { folderId: place.folderId, folderKey: nextKey, generation: 2 };
  const wrappedKey = await rewrapItemKey({
    wrappedKey: version.wrappedKey,
    itemId: place.itemId,
    from: { folderId: place.folderId, folderKey: place.folderKey, generation: 1 },
    to: next,
  });
  const rotated = { ...version, wrappedKey };
  expect(await decryptItem({ version: rotated, ...next, itemId: place.itemId, isTrustedSigner })).toEqual(content);
  await expect(
    decryptItem({ version: rotated, ...next, folderKey: place.folderKey, itemId: place.itemId, isTrustedSigner }),
  ).rejects.toThrow(DecryptionError);
  await expect(decryptItem({ version: rotated, ...place, isTrustedSigner })).rejects.toThrow(DecryptionError);
});

test("moving an item to another folder rewraps only its item key", async () => {
  const { author, isTrustedSigner, place } = await setUp();
  const version = await encryptItem({ content, ...place, signer: accountSigner(author) });
  const target = { folderId: "folder-2", folderKey: createFolderKey(), generation: 1 };
  const wrappedKey = await rewrapItemKey({
    wrappedKey: version.wrappedKey,
    itemId: place.itemId,
    from: place,
    to: target,
  });
  const moved = { ...version, wrappedKey };
  expect(moved.contentCiphertext).toBe(version.contentCiphertext);
  expect(await decryptItem({ version: moved, ...target, itemId: place.itemId, isTrustedSigner })).toEqual(content);
});

test("refuses content that isn't JSON", async () => {
  const { author, place } = await setUp();
  await expect(encryptItem({ content: undefined, ...place, signer: accountSigner(author) })).rejects.toThrow(
    "an item's content must be JSON",
  );
});

test("folder metadata (name, color) is encrypted under the folder key and signed", async () => {
  const { author, isTrustedSigner, folderKey } = await setUp();
  const metadata = { name: "Family", color: "#2F6FEB" };
  const sealed = await encryptFolderMetadata({
    metadata,
    folderId: "folder-1",
    folderKey,
    generation: 1,
    signer: accountSigner(author),
  });
  expect(JSON.stringify(sealed)).not.toContain("Family");
  expect(
    await decryptFolderMetadata({ sealed, folderId: "folder-1", folderKey, generation: 1, isTrustedSigner }),
  ).toEqual(metadata);
  await expect(
    decryptFolderMetadata({ sealed, folderId: "folder-2", folderKey, generation: 1, isTrustedSigner }),
  ).rejects.toThrow();
  await expect(
    decryptFolderMetadata({ sealed, folderId: "folder-1", folderKey, generation: 1, isTrustedSigner: () => false }),
  ).rejects.toThrow(SignatureError);
});
