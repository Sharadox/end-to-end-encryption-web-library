import type { Signer, UnlockedAccount } from "@sharadox/end-to-end-encryption-web-library/account-key/type";
import { encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import type {
  FolderKeyWrap,
  FolderMemberKey,
  FolderMemberKeypair,
} from "@sharadox/end-to-end-encryption-web-library/folder-key/type";
import { unwrapWithPrivateKey, wrapToPublicKey } from "@sharadox/end-to-end-encryption-web-library/public-key-wrap";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import { signMessage, verifyMessage } from "@sharadox/end-to-end-encryption-web-library/signature";
import { SignatureError } from "@sharadox/end-to-end-encryption-web-library/signature-error";

const fields = (folderId: string, generation: number, member: FolderMemberKey) => [
  folderId,
  String(generation),
  member.kind,
  member.identifier,
];

/**
 * A new folder key (32 random bytes), for a new folder or the next generation of one.
 *
 * @example
 * const folderKey = createFolderKey();
 */
export function createFolderKey(): Uint8Array {
  return randomBytes(32);
}

/**
 * An unlocked account as a folder member.
 *
 * @example
 * await openFolderKey({ wrap, folderId, generation, member: folderMember(account), signerPublicKey });
 */
export function folderMember(account: UnlockedAccount): FolderMemberKeypair {
  return {
    kind: "account",
    identifier: account.accountId,
    encryptionPublicKey: account.keypairs.encryption.publicKey,
    encryptionPrivateKey: account.keypairs.encryption.privateKey,
  };
}

/**
 * Wraps a folder key to a member's public key, for that folder, generation and member only, and signs the wrap.
 *
 * @example
 * const wrap = await wrapFolderKey({ folderKey, folderId, generation: 1, member, signer: accountSigner(account) });
 */
export async function wrapFolderKey({
  folderKey,
  folderId,
  generation,
  member,
  signer,
}: {
  folderKey: Uint8Array;
  folderId: string;
  generation: number;
  member: FolderMemberKey;
  signer: Signer;
}): Promise<FolderKeyWrap> {
  const context = fields(folderId, generation, member);
  const wrappedKey = await wrapToPublicKey({
    key: folderKey,
    recipientPublicKey: member.encryptionPublicKey,
    purpose: "folder-key",
    context,
  });
  const signature = await signMessage({
    privateKey: signer.signingPrivateKey,
    purpose: "folder-key-wrap",
    fields: [...context, encodeBase64Url(member.encryptionPublicKey), wrappedKey],
  });
  return { wrappedKey, signature };
}

/**
 * Opens a member's own wrap of a folder key, after checking it was signed by `signerPublicKey` (the member who
 * shared it, whose fingerprint the person can compare). `SignatureError` for anything forged, changed or moved;
 * `DecryptionError` when it isn't this member's.
 *
 * @example
 * const folderKey = await openFolderKey({ wrap, folderId, generation, member: folderMember(account), signerPublicKey });
 */
export async function openFolderKey({
  wrap,
  folderId,
  generation,
  member,
  signerPublicKey,
}: {
  wrap: FolderKeyWrap;
  folderId: string;
  generation: number;
  member: FolderMemberKeypair;
  signerPublicKey: Uint8Array;
}): Promise<Uint8Array> {
  const context = fields(folderId, generation, member);
  const signed = await verifyMessage({
    publicKey: signerPublicKey,
    signature: wrap.signature,
    purpose: "folder-key-wrap",
    fields: [...context, encodeBase64Url(member.encryptionPublicKey), wrap.wrappedKey],
  });
  if (!signed) throw new SignatureError();
  return unwrapWithPrivateKey({
    wrapped: wrap.wrappedKey,
    publicKey: member.encryptionPublicKey,
    privateKey: member.encryptionPrivateKey,
    purpose: "folder-key",
    context,
  });
}
