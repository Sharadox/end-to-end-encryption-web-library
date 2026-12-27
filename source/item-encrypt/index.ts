import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import type { Signer } from "@sharadox/end-to-end-encryption-web-library/account-key/type";
import type {
  FolderKeyPlace,
  FolderMetadataSealed,
  ItemEncryptInput,
  ItemPlace,
  ItemVersion,
  TrustedSignerCheck,
} from "@sharadox/end-to-end-encryption-web-library/item-encrypt/type";
import { pad, unpad } from "@sharadox/end-to-end-encryption-web-library/padding";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import { signMessage, verifyMessage } from "@sharadox/end-to-end-encryption-web-library/signature";
import { SignatureError } from "@sharadox/end-to-end-encryption-web-library/signature-error";
import { decryptSymmetric, encryptSymmetric } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";
import { bytesText, textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

const json = (content: unknown) => {
  const text = JSON.stringify(content) as string | undefined;
  if (text === undefined) throw new Error("an item's content must be JSON");
  return pad(textBytes(text));
};

const check = async (
  signingPublicKey: string,
  signature: string,
  purpose: string,
  fields: string[],
  isTrustedSigner: TrustedSignerCheck,
) => {
  const signed =
    isTrustedSigner(signingPublicKey) &&
    (await verifyMessage({ publicKey: decodeBase64Url(signingPublicKey), signature, purpose, fields }));
  if (!signed) throw new SignatureError();
};

const sign = (signer: Signer, purpose: string, fields: string[]) =>
  signMessage({ privateKey: signer.signingPrivateKey, purpose, fields });

const itemKeyPlace = ({ folderId, generation }: FolderKeyPlace, itemId: string) => ({
  purpose: "item-key",
  context: [folderId, String(generation), itemId],
});

/**
 * Encrypts an item's JSON (a calendar event, a login) under a new item key, padded to its size bucket, wraps the
 * item key under the folder key, and signs the content as its author.
 *
 * @example
 * const version = await encryptItem({ content: event, folderId, folderKey, generation, itemId, signer: accountSigner(account) });
 */
export async function encryptItem({ content, itemId, signer, ...folder }: ItemEncryptInput): Promise<ItemVersion> {
  const plaintext = json(content);
  const itemKey = randomBytes(32);
  const contentCiphertext = await encryptSymmetric({
    key: itemKey,
    keyIdentifier: "item",
    plaintext,
    purpose: "item-content",
    context: [itemId],
  });
  const wrappedKey = await encryptSymmetric({
    key: folder.folderKey,
    keyIdentifier: folder.folderId,
    plaintext: itemKey,
    ...itemKeyPlace(folder, itemId),
  });
  const signature = await sign(signer, "item-content", [itemId, contentCiphertext]);
  return { wrappedKey, contentCiphertext, signature, signingPublicKey: encodeBase64Url(signer.signingPublicKey) };
}

/**
 * Decrypts an item version, after checking its author is trusted (`isTrustedSigner`: a folder member's key) and
 * signed it. `SignatureError` for an untrusted or forged author; `DecryptionError` for a wrong folder key.
 *
 * @example
 * const event = await decryptItem({ version, folderId, folderKey, generation, itemId, isTrustedSigner });
 */
export async function decryptItem({
  version,
  itemId,
  isTrustedSigner,
  ...folder
}: ItemPlace & { version: ItemVersion; isTrustedSigner: TrustedSignerCheck }): Promise<unknown> {
  await check(
    version.signingPublicKey,
    version.signature,
    "item-content",
    [itemId, version.contentCiphertext],
    isTrustedSigner,
  );
  const itemKey = await decryptSymmetric({
    key: folder.folderKey,
    sealed: version.wrappedKey,
    ...itemKeyPlace(folder, itemId),
  });
  const plaintext = await decryptSymmetric({
    key: itemKey,
    sealed: version.contentCiphertext,
    purpose: "item-content",
    context: [itemId],
  });
  return JSON.parse(bytesText(unpad(plaintext)));
}

/**
 * Wraps an item's key again under another folder key: the next generation after a member left, or another folder
 * when the item moves. The content is never touched.
 *
 * @example
 * const wrappedKey = await rewrapItemKey({ wrappedKey: version.wrappedKey, itemId, from: old, to: next });
 */
export async function rewrapItemKey({
  wrappedKey,
  itemId,
  from,
  to,
}: {
  wrappedKey: string;
  itemId: string;
  from: FolderKeyPlace;
  to: FolderKeyPlace;
}): Promise<string> {
  const itemKey = await decryptSymmetric({ key: from.folderKey, sealed: wrappedKey, ...itemKeyPlace(from, itemId) });
  return encryptSymmetric({
    key: to.folderKey,
    keyIdentifier: to.folderId,
    plaintext: itemKey,
    ...itemKeyPlace(to, itemId),
  });
}

/**
 * Encrypts a folder's metadata (its name, color, description) under the folder key, padded, and signs it.
 *
 * @example
 * const sealed = await encryptFolderMetadata({ metadata: { name: "Family" }, folderId, folderKey, generation, signer });
 */
export async function encryptFolderMetadata({
  metadata,
  signer,
  ...folder
}: FolderKeyPlace & { metadata: unknown; signer: Signer }): Promise<FolderMetadataSealed> {
  const context = [folder.folderId, String(folder.generation)];
  const ciphertext = await encryptSymmetric({
    key: folder.folderKey,
    keyIdentifier: folder.folderId,
    plaintext: json(metadata),
    purpose: "folder-metadata",
    context,
  });
  const signature = await sign(signer, "folder-metadata", [...context, ciphertext]);
  return { ciphertext, signature, signingPublicKey: encodeBase64Url(signer.signingPublicKey) };
}

/**
 * Decrypts a folder's metadata after checking its signer is trusted.
 *
 * @example
 * const { name } = (await decryptFolderMetadata({ sealed, folderId, folderKey, generation, isTrustedSigner })) as { name: string };
 */
export async function decryptFolderMetadata({
  sealed,
  isTrustedSigner,
  ...folder
}: FolderKeyPlace & { sealed: FolderMetadataSealed; isTrustedSigner: TrustedSignerCheck }): Promise<unknown> {
  const context = [folder.folderId, String(folder.generation)];
  await check(
    sealed.signingPublicKey,
    sealed.signature,
    "folder-metadata",
    [...context, sealed.ciphertext],
    isTrustedSigner,
  );
  const plaintext = await decryptSymmetric({
    key: folder.folderKey,
    sealed: sealed.ciphertext,
    purpose: "folder-metadata",
    context,
  });
  return JSON.parse(bytesText(unpad(plaintext)));
}
