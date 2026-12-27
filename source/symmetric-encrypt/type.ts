/** Where a ciphertext belongs: its purpose and the ids of its place. Both are bound into its associated data. */
export type Place = {
  /** What the ciphertext is (`item-content`, `item-key`, `folder-metadata`, `account-private-keys`…). */
  purpose: string;
  /** The ids it belongs to (account, folder, generation, item…), in a fixed order per purpose. */
  context: string[];
};

/** What `encryptSymmetric` takes. */
export type SymmetricEncryptInput = Place & {
  /** 32 raw bytes, or a non-extractable AES-GCM CryptoKey (a device key). */
  key: Uint8Array | CryptoKey;
  /** Names the key in the ciphertext (letters, digits and hyphens, at most 64), so a reader knows which to use. */
  keyIdentifier: string;
  plaintext: Uint8Array;
};

/** What `decryptSymmetric` takes. */
export type SymmetricDecryptInput = Place & {
  key: Uint8Array | CryptoKey;
  /** `e2e1.<key identifier>.<nonce>.<ciphertext and tag>`. */
  sealed: string;
};
