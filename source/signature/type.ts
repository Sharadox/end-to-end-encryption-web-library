/** What `signMessage` takes. */
export type SignInput = {
  /** The signer's Ed25519 private key (PKCS #8). */
  privateKey: Uint8Array;
  /** What is signed (`folder-key-wrap`, `item-content`…). */
  purpose: string;
  fields: string[];
};

/** What `verifyMessage` takes. */
export type VerifyInput = {
  /** The signer's Ed25519 public key, raw. */
  publicKey: Uint8Array;
  signature: string;
  purpose: string;
  fields: string[];
};
