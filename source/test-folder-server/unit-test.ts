import { expect, test } from "vitest";
import { createTestFolderServer } from "@sharadox/end-to-end-encryption-web-library/test-folder-server";
import { createFolderClient } from "@sharadox/end-to-end-encryption-web-library/folder-client";

const ADDRESS = "https://calendar.example";

const call = async (
  server: ReturnType<typeof createTestFolderServer>,
  token: string | undefined,
  path: string,
  body?: unknown,
) => {
  const response = await server.fetch(new URL(path, ADDRESS), {
    method: body === undefined ? "GET" : "POST",
    headers: token ? { authorization: `Bearer ${token}` } : {},
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });
  return { status: response.status, body: (await response.json()) as Record<string, unknown> };
};

const setUp = async () => {
  const server = createTestFolderServer();
  const owner = await server.addAccount("owner");
  const friend = await server.addAccount("friend");
  const own = createFolderClient({
    address: ADDRESS,
    token: owner.token,
    fetch: server.fetch,
    identity: owner.identity,
  });
  const folderId = await own.folderCreate({ metadata: { name: "Personal" } });
  return { server, owner, friend, own, folderId };
};

test("refuses a request without a valid token, an unknown path and a body that isn't JSON", async () => {
  const { server, owner } = await setUp();
  expect((await call(server, undefined, "/api/folder/list")).status).toBe(401);
  expect((await call(server, "wrong", "/api/folder/list")).status).toBe(401);
  expect(await call(server, owner.token, "/api/folder/unknown")).toEqual({ status: 404, body: { error: "not-found" } });
  expect((await call(server, owner.token, "/api/folder/rename", "{nope")).status).toBe(400);
});

test("refuses changes from members without the permission, and from strangers", async () => {
  const { server, owner, friend, own, folderId } = await setUp();
  await own.memberAdd({ folderId, identifier: "friend", permission: { write: false, delete: false, share: false } });
  const forbidden = { status: 403, body: { error: "forbidden" } };
  expect(await call(server, friend.token, "/api/folder/rename", { folderId, metadata: {} })).toEqual(forbidden);
  expect(await call(server, friend.token, "/api/folder/delete", { folderId })).toEqual(forbidden);
  expect(
    await call(server, friend.token, "/api/folder/member/set", { folderId, memberId: "x", permission: {} }),
  ).toEqual(forbidden);
  expect(
    await call(server, friend.token, "/api/folder/member/add", {
      folderId,
      member: { kind: "account", identifier: "owner" },
    }),
  ).toEqual(forbidden);
  const stranger = await server.addAccount("stranger");
  expect((await call(server, stranger.token, `/api/item/list?folder=${folderId}`)).status).toBe(403);
  expect((await call(server, stranger.token, `/api/folder/member/list?folder=${folderId}`)).status).toBe(403);
  expect((await call(server, friend.token, `/api/item/list?folder=${folderId}`)).status).toBe(403);
  expect((await call(server, owner.token, `/api/item/list?folder=missing`)).status).toBe(404);
  const itemId = await own.itemCreate({ folderId, content: {} });
  await call(server, friend.token, "/api/folder/member/accept", { folderId });
  expect(await call(server, friend.token, "/api/item/delete", { itemId })).toEqual(forbidden);
  expect(await call(server, friend.token, "/api/item/write", { itemId, generation: 1, version: {} })).toEqual(
    forbidden,
  );
  expect(
    await call(server, friend.token, "/api/item/move", { itemId, folderId, generation: 1, wrappedKey: "" }),
  ).toEqual(forbidden);
  expect(
    await call(server, friend.token, "/api/folder/key/rotate", { folderId, generation: 2, wraps: [], items: [] }),
  ).toEqual(forbidden);
});

test("refuses the owner's removal, stale generations, duplicate ids, a rotation that leaves anyone out, and writes during a rotation", async () => {
  const { server, owner, own, folderId } = await setUp();
  const members = await own.memberList({ folderId });
  expect(
    (await call(server, owner.token, "/api/folder/member/remove", { folderId, memberId: members[0]!.id })).status,
  ).toBe(409);
  const itemId = await own.itemCreate({ folderId, content: {} });
  const version = server.storedItem(itemId).version;
  expect(
    (await call(server, owner.token, "/api/item/create", { id: itemId, folderId, generation: 1, version })).status,
  ).toBe(409);
  expect(
    (await call(server, owner.token, "/api/item/create", { id: "new", folderId, generation: 9, version })).body,
  ).toEqual({ error: "conflict" });
  expect(
    (await call(server, owner.token, "/api/item/write", { itemId: "missing", generation: 1, version })).status,
  ).toBe(404);
  expect(
    (await call(server, owner.token, "/api/folder/key/rotate", { folderId, generation: 3, wraps: [], items: [] }))
      .status,
  ).toBe(409);
  expect(
    (await call(server, owner.token, "/api/folder/key/rotate", { folderId, generation: 2, wraps: [], items: [] }))
      .status,
  ).toBe(409);
  await server.addAccount("friend-2");
  await own.memberAdd({ folderId, identifier: "friend-2", permission: { write: false, delete: false, share: false } });
  const friend = (await own.memberList({ folderId })).find((member) => member.identifier === "friend-2")!;
  expect(
    (await call(server, owner.token, "/api/folder/member/remove", { folderId, memberId: friend.id })).body,
  ).toEqual({ generation: 2 });
  expect(
    (await call(server, owner.token, "/api/item/create", { id: "during", folderId, generation: 1, version })).body,
  ).toEqual({ error: "rotation" });
  expect((await call(server, owner.token, "/api/folder/member/remove", { folderId, memberId: "missing" })).status).toBe(
    404,
  );
  expect(
    (await call(server, owner.token, "/api/folder/member/set", { folderId, memberId: "missing", permission: {} }))
      .status,
  ).toBe(404);
});

test("public keys: an account by identifier, an Access by kind, one's own account without one", async () => {
  const { server, owner } = await setUp();
  const agent = await server.addAccess("agent", "owner");
  expect((await call(server, owner.token, "/api/account/public-key/read?identifier=owner")).body).toMatchObject({
    kind: "account",
    identifier: "owner",
    generation: 1,
  });
  expect(
    (await call(server, owner.token, "/api/account/public-key/read?identifier=agent&kind=access")).body,
  ).toMatchObject({ kind: "access", identifier: "agent" });
  expect((await call(server, agent.token, "/api/account/public-key/read")).body).toMatchObject({
    kind: "account",
    identifier: "owner",
  });
  expect((await call(server, owner.token, "/api/account/public-key/read?identifier=nobody&kind=access")).status).toBe(
    404,
  );
});

test("an account's own public keys, a folder created twice or without the creator, a deleted folder's items, a Request", async () => {
  const { server, owner, own, folderId } = await setUp();
  expect((await call(server, owner.token, "/api/account/public-key/read")).body).toMatchObject({ identifier: "owner" });
  expect(
    (
      await call(server, owner.token, "/api/folder/create", {
        id: folderId,
        metadata: {},
        wraps: [{ kind: "account", identifier: "owner" }],
      })
    ).status,
  ).toBe(409);
  expect((await call(server, owner.token, "/api/folder/create", { id: "other", metadata: {}, wraps: [] })).status).toBe(
    409,
  );
  const itemId = await own.itemCreate({ folderId, content: {} });
  await own.folderDelete({ folderId });
  expect((await call(server, owner.token, `/api/item/read?item=${itemId}`)).status).toBe(404);
  const response = await server.fetch(new Request(new URL("/api/folder/list", ADDRESS)), {
    headers: { authorization: `Bearer ${owner.token}` },
  });
  expect(await response.json()).toEqual({ folders: [] });
});

test("stores an item's readable part from a create or a write, keeps it when a write has none, returns it in reads, and holds none for an unknown item", async () => {
  const { server, owner, own, folderId } = await setUp();
  const itemId = await own.itemCreate({ folderId, content: {} });
  const version = server.storedItem(itemId).version;
  expect(server.storedReadable(itemId)).toBeUndefined();
  const id = "0190a000-0000-7000-8000-000000000001";
  expect(
    (await call(server, owner.token, "/api/item/create", { id, folderId, generation: 1, version, readable: [1, 2] }))
      .status,
  ).toBe(200);
  expect(server.storedReadable(id)).toEqual([1, 2]);
  expect(
    (await call(server, owner.token, "/api/item/write", { itemId: id, generation: 1, version, readable: null })).status,
  ).toBe(200);
  expect(server.storedReadable(id)).toBeNull();
  expect((await call(server, owner.token, "/api/item/write", { itemId: id, generation: 1, version })).status).toBe(200);
  expect(server.storedReadable(id)).toBeNull();
  expect((await call(server, owner.token, `/api/item/read?item=${id}`)).body).toMatchObject({ id, readable: null });
  expect("readable" in (await call(server, owner.token, `/api/item/read?item=${itemId}`)).body).toBe(false);
  const { items } = (await call(server, owner.token, `/api/item/list?folder=${folderId}`)).body as {
    items: Record<string, unknown>[];
  };
  expect(items.map((one) => ("readable" in one ? one.readable : "none"))).toEqual(["none", null]);
  expect(() => server.storedReadable("missing")).toThrow();
});
