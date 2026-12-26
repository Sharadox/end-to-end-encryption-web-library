/** A folder member as a wrap needs it: who (an account, or an artificial-intelligence Access) and its public key. */
export type FolderMemberKey = {
  kind: "account" | "access";
  /** The account's or the Access's id. */
  identifier: string;
  encryptionPublicKey: Uint8Array;
};

/** A member opening its own wrap: also its private key. */
export type FolderMemberKeypair = FolderMemberKey & { encryptionPrivateKey: Uint8Array };

/** A folder key wrapped to one member, signed by whoever wrapped it (base64url). */
export type FolderKeyWrap = { wrappedKey: string; signature: string };
