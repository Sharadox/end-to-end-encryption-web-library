import type { Signer } from "@sharadox/end-to-end-encryption-web-library/account-key/type";

/** Where an item lives: its folder, the folder key's generation and the key itself, and the item. */
export type ItemPlace = { folderId: string; folderKey: Uint8Array; generation: number; itemId: string };

/** A folder key and where it belongs, without an item. */
export type FolderKeyPlace = { folderId: string; folderKey: Uint8Array; generation: number };

/** One encrypted version of an item, as the server keeps it (base64url strings). */
export type ItemVersion = {
  /** The item key, wrapped under the folder key. */
  wrappedKey: string;
  /** The item's JSON, padded and encrypted under the item key. */
  contentCiphertext: string;
  /** The author's signature over the item and its content. */
  signature: string;
  /** The author's Ed25519 public key. */
  signingPublicKey: string;
};

/** A folder's encrypted metadata (its name, color…), signed. */
export type FolderMetadataSealed = { ciphertext: string; signature: string; signingPublicKey: string };

/** Decides whether a signing public key (base64url) belongs to someone trusted here: a member of the folder. */
export type TrustedSignerCheck = (signingPublicKey: string) => boolean;

/** What `encryptItem` takes. */
export type ItemEncryptInput = ItemPlace & { content: unknown; signer: Signer };
