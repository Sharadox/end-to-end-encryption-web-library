/**
 * The folder API's paths, the same on every product built on folders (Sharadox Calendar, Sharadox Credentials):
 * reads are `GET` with query parameters, changes `POST` with a JSON body (`FolderApiBody`), each with the account's
 * cookies or an Access token (`Authorization: Bearer …`). Bodies carry only ids, ciphertext, wraps and signatures.
 *
 * @example
 * await fetch(new URL(FOLDER_API_PATH["item-create"], address), { method: "POST", body: JSON.stringify(body) });
 */
export const FOLDER_API_PATH = {
  "folder-list": "/api/folder/list",
  "folder-create": "/api/folder/create",
  "folder-rename": "/api/folder/rename",
  "folder-delete": "/api/folder/delete",
  "folder-member-list": "/api/folder/member/list",
  "folder-member-add": "/api/folder/member/add",
  "folder-member-accept": "/api/folder/member/accept",
  "folder-member-set": "/api/folder/member/set",
  "folder-member-remove": "/api/folder/member/remove",
  "folder-key-rotate": "/api/folder/key/rotate",
  "item-list": "/api/item/list",
  "item-read": "/api/item/read",
  "item-create": "/api/item/create",
  "item-write": "/api/item/write",
  "item-move": "/api/item/move",
  "item-delete": "/api/item/delete",
  "item-restore": "/api/item/restore",
  "public-key-read": "/api/account/public-key/read",
} as const;
