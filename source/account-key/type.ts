import type { Keypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create/type";

/** What the server keeps of an account's keys (all base64url): public keys readable, private keys encrypted. */
export type AccountKeyRecord = {
  generation: number;
  encryptionPublicKey: string;
  signingPublicKey: string;
  /** The private keys, encrypted under the account key. */
  privateKeyCiphertext: string;
};

/** An account's keys once unlocked, held in memory by its client only. */
export type UnlockedAccount = {
  accountId: string;
  generation: number;
  /** The account key: 32 bytes that never leave a client unwrapped. */
  accountKey: Uint8Array;
  keypairs: Keypairs;
};

/** An unlocked account and the record to store for it. */
export type AccountKeyResult = { account: UnlockedAccount; record: AccountKeyRecord };

/** What signs: an Ed25519 keypair. */
export type Signer = { signingPublicKey: Uint8Array; signingPrivateKey: Uint8Array };
