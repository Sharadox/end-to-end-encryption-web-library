import type { Place } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt/type";

/** What `wrapToPublicKey` takes. */
export type PublicKeyWrapInput = Place & {
  /** The key to wrap (32 bytes). */
  key: Uint8Array;
  /** The recipient's X25519 public key, raw. */
  recipientPublicKey: Uint8Array;
};

/** What `unwrapWithPrivateKey` takes: the recipient's own X25519 keypair. */
export type PublicKeyUnwrapInput = Place & {
  wrapped: string;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
};
