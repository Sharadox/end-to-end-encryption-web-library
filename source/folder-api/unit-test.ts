import { expect, test } from "vitest";
import { FOLDER_API_PATH } from "@sharadox/end-to-end-encryption-web-library/folder-api";

test("every change and read has its path, object then verb", () => {
  expect(FOLDER_API_PATH).toEqual({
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
  });
});
