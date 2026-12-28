import type { FolderIdentity } from "@sharadox/end-to-end-encryption-web-library/folder-client/type";
import type { ItemEntry } from "@sharadox/end-to-end-encryption-web-library/folder-api/type";

/** A person or an agent of the test server: its token and the identity its client uses. */
export type TestFolderUser = { token: string; identity: FolderIdentity };

/** The in-memory folder server: a `fetch` that answers the folder API, and helpers to set it up and attack it. */
export type TestFolderServer = {
  fetch: typeof fetch;
  addAccount: (identifier: string) => Promise<TestFolderUser>;
  addAccess: (identifier: string, ownerAccount: string) => Promise<TestFolderUser>;
  /** Everything the server holds, to check it holds no plaintext. */
  stored: () => unknown;
  storedItem: (itemId: string) => ItemEntry;
  /**
   * The readable part (not encrypted) an item's last create or write sent, `undefined` when none did; it throws for
   * an unknown item. Reads (`item-list`, `item-read`) return it as the entry's `readable`, left out when none was sent.
   */
  storedReadable: (itemId: string) => unknown;
  /**
   * Like the database when an account or Access is deleted (encrypted-folder-web-library's migration
   * `0004-member-delete-rotation` and `0006-member-delete-anonymous`): its token stops working, folders it owns go with
   * their items, and in every other folder it stays as an anonymous former member (its public keys only, so the items
   * it signed still verify); a folder it was a current member of starts a rotation (a removed member's going starts
   * none).
   */
  deleteMember: (identifier: string) => void;
  /** A malicious server swapping two items' ciphertexts. */
  swapItemVersions: (one: string, two: string) => void;
  /** A malicious server forging a member's wrap. */
  forgeWrap: (folderId: string, identifier: string) => void;
};
