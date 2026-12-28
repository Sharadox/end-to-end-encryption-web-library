import type { FolderMetadataSealed, ItemVersion } from "@sharadox/end-to-end-encryption-web-library/item-encrypt/type";

/** What a member may do in a folder besides reading (holding the key is reading). */
export type FolderPermission = { write: boolean; delete: boolean; share: boolean };

/** A signed folder key wrap as the server hands it to the member it belongs to. */
export type FolderWrapEntry = { wrappedKey: string; signature: string; signingPublicKey: string };

/** One folder the caller belongs to (`GET /api/folder/list`). */
export type FolderEntry = {
  id: string;
  /** The folder key's current generation. */
  generation: number;
  metadata: FolderMetadataSealed;
  permission: FolderPermission;
  owner: boolean;
  /** A member was removed and the next generation isn't in place yet: writes are refused. */
  rotation: boolean;
  /** Not accepted yet. */
  invitation: boolean;
  /**
   * The caller's own default folder (made with `default: true`): its owner is the caller's account (an Access's owner
   * account). At most one per account; another member of it sees `false`.
   */
  default: boolean;
  /** The caller's own wrap of the current generation's key. */
  wrap: FolderWrapEntry;
};

/** Who a member is: an account, or an artificial-intelligence Access. */
export type MemberIdentity = { kind: "account" | "access"; identifier: string };

/**
 * A member whose account or Access was deleted: nothing of it is kept but its public keys (and so no identifier), so
 * the items it signed can still be checked. Always `former`.
 */
export type AnonymousMemberIdentity = { kind: "anonymous"; identifier: null };

/**
 * A folder's member (`GET /api/folder/member/list`); `former` members are kept while items they signed remain, an
 * `anonymous` one (its account or Access deleted) with its public keys only.
 */
export type MemberEntry = (MemberIdentity | AnonymousMemberIdentity) & {
  id: string;
  encryptionPublicKey: string;
  signingPublicKey: string;
  permission: FolderPermission;
  owner: boolean;
  invitation: boolean;
  former: boolean;
};

/** An account's or an Access's public keys (`GET /api/account/public-key/read`). */
export type PublicKeyEntry = MemberIdentity & {
  generation: number;
  encryptionPublicKey: string;
  signingPublicKey: string;
};

/**
 * One item (`GET /api/item/list`, `/api/item/read`). `readable` is its part that is NOT encrypted, as the product's
 * server holds it (Calendar's event times); left out when the product keeps none for the item.
 */
export type ItemEntry = {
  id: string;
  folderId: string;
  generation: number;
  version: ItemVersion;
  deleted: boolean;
  readable?: unknown;
};

/** A page of items. */
export type ItemPage = { items: ItemEntry[]; nextCursor: string | null };

/** The bodies of the folder API's changes (all `POST`, JSON). */
export type FolderApiBody = {
  "folder-create": {
    id: string;
    metadata: FolderMetadataSealed;
    wraps: (MemberIdentity & { wrappedKey: string; signature: string })[];
    /**
     * Makes it the owner account's default folder (the one a product opens first, Calendar's "Personal"), at most one
     * per account: refused as `409 default-exists` when the account has one already, and nothing is written.
     */
    default?: boolean;
  };
  "folder-rename": { folderId: string; metadata: FolderMetadataSealed };
  "folder-delete": { folderId: string };
  "folder-member-add": {
    folderId: string;
    member: MemberIdentity;
    permission: FolderPermission;
    wrappedKey: string;
    signature: string;
  };
  "folder-member-accept": { folderId: string };
  "folder-member-set": { folderId: string; memberId: string; permission: FolderPermission };
  "folder-member-remove": { folderId: string; memberId: string };
  "folder-key-rotate": {
    folderId: string;
    generation: number;
    metadata: FolderMetadataSealed;
    wraps: { memberId: string; wrappedKey: string; signature: string }[];
    items: { itemId: string; wrappedKey: string }[];
  };
  /**
   * `readable` is the item's optional part that is NOT encrypted (any JSON value), which the server stores in the
   * product's own tables in the same transaction (Calendar's event times, for reminders).
   */
  "item-create": { id: string; folderId: string; generation: number; version: ItemVersion; readable?: unknown };
  /** `readable` replaces the item's readable part; left out, the stored one stays. */
  "item-write": { itemId: string; generation: number; version: ItemVersion; readable?: unknown };
  "item-move": { itemId: string; folderId: string; generation: number; wrappedKey: string };
  "item-delete": { itemId: string };
  "item-restore": { itemId: string };
};

/** Every change the folder API takes. */
export type FolderApiChange = keyof FolderApiBody;
