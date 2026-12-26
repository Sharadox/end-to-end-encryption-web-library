/** What `deriveKey` takes: HKDF-SHA-256's input keying material, salt and info, and the length wanted. */
export type KeyDeriveInput = {
  input: Uint8Array;
  salt: Uint8Array;
  /** The purpose, so each use gets its own key (`sharadox/recovery-wrap/v1`). */
  info: string | Uint8Array;
  /** Bytes wanted, 32 by default. */
  length?: number;
};
