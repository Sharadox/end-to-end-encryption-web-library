import type { FolderPermission, MemberEntry } from "@sharadox/end-to-end-encryption-web-library/folder-api/type";
import type { Keypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create/type";

/** Who the client acts as: an account (unlocked in a browser) or an agent's artificial-intelligence Access. */
export type FolderIdentity = { kind: "account" | "access"; identifier: string; keypairs: Keypairs };

/** What `createFolderClient` takes. */
export type FolderClientOptions = {
  /** The product's origin, for example `https://calendar.sharadox.com`. */
  address: string;
  /** An Access token, sent as `Authorization: Bearer …`; leave it out in a browser that signs in by cookie. */
  token?: string;
  /** The `fetch` to use (the platform's by default). */
  fetch?: typeof fetch;
  identity: FolderIdentity;
};

/**
 * Who invited the caller to a folder: whoever signed the caller's own wrap of the folder key ("who signed your key").
 * The wrap's signature is verified against `signingPublicKey` before the folder opens, and that key must be the
 * caller's own or a member's, so the server can't put a stranger here. Show it by `fingerprint` for the person to
 * compare with the inviter's own (`memberList` shows every member's), as the server could still lie about which
 * member holds a key.
 */
export type FolderInviter = {
  /** The signer's signing public key (base64url), as on the wrap. */
  signingPublicKey: string;
  /**
   * The signer's fingerprint (the `fingerprint` module), the same one `memberList` and `memberAdd` show: from the
   * caller's own keys when the caller signed it (their own folders), otherwise from the matching member's keys.
   */
  fingerprint: string;
  /**
   * The folder member whose current signing key is `signingPublicKey`, found in the member list `folderList` reads
   * anyway. Left out when no member holds that key (only possible for the caller's own key, when the server leaves
   * the caller out of the list); then `memberList` and a match on `signingPublicKey` is the way to look again.
   */
  memberId?: string;
};

/** A folder, its metadata decrypted. */
export type Folder = {
  id: string;
  generation: number;
  metadata: unknown;
  permission: FolderPermission;
  owner: boolean;
  rotation: boolean;
  invitation: boolean;
  /** The caller's own default folder (see `folderCreate`'s `default`). */
  default: boolean;
  /** Who invited the caller: the member who signed the caller's folder key (see `FolderInviter`). */
  inviter: FolderInviter;
};

/** A member, with the fingerprint to compare. */
export type Member = MemberEntry & { fingerprint: string };

/**
 * An item, its content decrypted. `readable` is passed through as the server sent it and is NOT encrypted (nor
 * signed): the server could have changed it. Show it with the Not Encrypted badge and its reason; it is left out when
 * the server holds none for the item.
 */
export type Item = {
  id: string;
  folderId: string;
  /** Its signature checked against a member's key (a current, former or anonymous one) and its content decrypted. */
  verified: true;
  content: unknown;
  deleted: boolean;
  signingPublicKey: string;
  readable?: unknown;
};

/**
 * An item that failed its check (a signature by no member's key, or a ciphertext that doesn't open): it never closes
 * its folder, and it has no content. Show it as "Can't Be Verified", never anything the server says about it.
 */
export type UnverifiedItem = {
  id: string;
  folderId: string;
  verified: false;
  deleted: boolean;
  signingPublicKey: string;
  /** Never present: whatever the item holds is not shown (a product reading `content` finds nothing to parse). */
  content?: undefined;
  /** Never present, as `content`. */
  readable?: undefined;
};

/** A page of items: each one verified, or marked as failing its check. */
export type ItemPage = { items: (Item | UnverifiedItem)[]; nextCursor: string | null };

/** The folder client: every action of the folder API, with every encryption, check and signature done inside. */
export type FolderClient = {
  /**
   * Every folder the identity belongs to, its metadata decrypted, each with its `inviter` (who signed the caller's
   * folder key, to show by fingerprint).
   *
   * @example
   * const [folder] = await client.folderList();
   * folder.inviter.fingerprint; // "3F2A 91C0 …": compare it with the inviter's own
   */
  folderList: () => Promise<Folder[]>;
  /**
   * Makes a folder, the identity's account its owner (an Access's owner account), and answers its id. With
   * `default: true` it becomes that account's default folder, at most one per account, even when several tabs or
   * devices make it at once: another is refused with a `FolderApiError` of status 409 and reason `default-exists`,
   * after which the list's `default` finds the one there is.
   *
   * @example
   * const id = await client
   *   .folderCreate({ metadata: { name: "Personal" }, default: true })
   *   .catch(async (error) => {
   *     if (!(error instanceof FolderApiError) || error.reason !== "default-exists") throw error;
   *     return (await client.folderList()).find((folder) => folder.default)!.id;
   *   });
   */
  folderCreate: (input: { metadata: unknown; default?: boolean }) => Promise<string>;
  folderRename: (input: { folderId: string; metadata: unknown }) => Promise<void>;
  folderDelete: (input: { folderId: string }) => Promise<void>;
  /** The folder's current key, opened for this identity (for a product's own encryption needs). */
  folderKey: (input: { folderId: string }) => Promise<Uint8Array>;
  memberList: (input: { folderId: string }) => Promise<Member[]>;
  memberAdd: (input: {
    folderId: string;
    identifier: string;
    kind?: "account" | "access";
    permission: FolderPermission;
  }) => Promise<{ fingerprint: string }>;
  memberAccept: (input: { folderId: string }) => Promise<void>;
  memberSet: (input: { folderId: string; memberId: string; permission: FolderPermission }) => Promise<void>;
  /** Removes a member, then rotates the folder key so they can't read anything written after. */
  memberRemove: (input: { folderId: string; memberId: string }) => Promise<void>;
  /**
   * Gives a folder whose `rotation` is pending its next key: a member's account or Access was deleted (or a removal
   * stopped halfway), and writes wait until a member who may share does this. Every remaining member gets the new key
   * and every item's key is rewrapped; a conflict when nothing is pending.
   *
   * @example
   * for (const folder of await client.folderList()) if (folder.rotation && folder.permission.share) await client.folderRotate({ folderId: folder.id });
   */
  folderRotate: (input: { folderId: string }) => Promise<void>;
  itemList: (input: { folderId: string; cursor?: string; limit?: number }) => Promise<ItemPage>;
  itemRead: (input: { itemId: string }) => Promise<Item | UnverifiedItem>;
  /**
   * Encrypts `content` and creates the item. `readable` (optional, any JSON value) is sent beside the ciphertext and
   * is NOT encrypted: the server and Sharadox can read it. Use it only for what the server must read (Calendar's
   * event times, for reminders), and show it in the interface with the Not Encrypted badge and its reason.
   *
   * @example
   * await client.itemCreate({ folderId, content: { title: "Dentist" }, readable: { startsAt: "2027-01-04T10:00:00Z" } });
   */
  itemCreate: (input: { folderId: string; content: unknown; readable?: unknown }) => Promise<string>;
  /**
   * Encrypts `content` and writes it over the item. `readable` (optional) is NOT encrypted, as in `itemCreate`; left
   * out, the readable part the server holds stays as it was.
   *
   * @example
   * await client.itemWrite({ itemId, content: { title: "Dentist" }, readable: { startsAt: "2027-01-05T10:00:00Z" } });
   */
  itemWrite: (input: { itemId: string; content: unknown; readable?: unknown }) => Promise<void>;
  itemMove: (input: { itemId: string; folderId: string }) => Promise<void>;
  itemDelete: (input: { itemId: string }) => Promise<void>;
  itemRestore: (input: { itemId: string }) => Promise<void>;
};
