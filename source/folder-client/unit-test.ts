import { expect, test } from "vitest";
import { encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { fingerprint } from "@sharadox/end-to-end-encryption-web-library/fingerprint";
import { decryptItem } from "@sharadox/end-to-end-encryption-web-library/item-encrypt";
import { createFolderClient } from "@sharadox/end-to-end-encryption-web-library/folder-client";
import { FolderApiError } from "@sharadox/end-to-end-encryption-web-library/folder-api-error";
import { SignatureError } from "@sharadox/end-to-end-encryption-web-library/signature-error";
import { createTestFolderServer } from "@sharadox/end-to-end-encryption-web-library/test-folder-server";

const ADDRESS = "https://calendar.example";
const NO_PERMISSION = { write: false, delete: false, share: false };

const setUp = async () => {
  const server = createTestFolderServer();
  const owner = await server.addAccount("owner");
  const friend = await server.addAccount("friend");
  const agent = await server.addAccess("agent", "owner");
  const client = (person: typeof owner) =>
    createFolderClient({ address: ADDRESS, token: person.token, fetch: server.fetch, identity: person.identity });
  return { server, owner, friend, agent, client };
};

test("creates a folder and keeps its items end-to-end encrypted", async () => {
  const { server, owner, client } = await setUp();
  const own = client(owner);
  const folderId = await own.folderCreate({ metadata: { name: "Personal" } });
  const itemId = await own.itemCreate({ folderId, content: { title: "Dentist", startsAt: "2027-01-04T10:00:00Z" } });
  expect(JSON.stringify(server.stored())).not.toContain("Dentist");
  expect(JSON.stringify(server.stored())).not.toContain("Personal");
  const folders = await own.folderList();
  expect(folders).toMatchObject([{ id: folderId, metadata: { name: "Personal" }, owner: true, generation: 1 }]);
  expect(folders[0]!.permission).toEqual({ write: true, delete: true, share: true });
  expect(await own.itemRead({ itemId })).toMatchObject({
    id: itemId,
    folderId,
    content: { title: "Dentist" },
    deleted: false,
  });
  await own.itemWrite({ itemId, content: { title: "Dentist (moved)" } });
  const page = await own.itemList({ folderId });
  expect(page.items.map((item) => item.content)).toEqual([{ title: "Dentist (moved)" }]);
  expect(page.nextCursor).toBeNull();
  await own.itemDelete({ itemId });
  expect((await own.itemRead({ itemId })).deleted).toBe(true);
  await own.itemRestore({ itemId });
  expect((await own.itemRead({ itemId })).deleted).toBe(false);
  await own.folderRename({ folderId, metadata: { name: "Mine" } });
  expect((await own.folderList())[0]!.metadata).toEqual({ name: "Mine" });
});

test("reads every page of a long folder", async () => {
  const { owner, client } = await setUp();
  const own = client(owner);
  const folderId = await own.folderCreate({ metadata: { name: "Many" } });
  for (let index = 0; index < 5; index += 1) await own.itemCreate({ folderId, content: { index } });
  const first = await own.itemList({ folderId, limit: 2 });
  expect(first.items).toHaveLength(2);
  const second = await own.itemList({ folderId, limit: 2, cursor: first.nextCursor! });
  const third = await own.itemList({ folderId, limit: 2, cursor: second.nextCursor! });
  expect([...first.items, ...second.items, ...third.items].map((item) => item.content)).toEqual(
    [0, 1, 2, 3, 4].map((index) => ({ index })),
  );
  expect(third.nextCursor).toBeNull();
});

test("shares a folder: the member accepts, reads, and can't write without the permission", async () => {
  const { owner, friend, client } = await setUp();
  const own = client(owner);
  const theirs = client(friend);
  const folderId = await own.folderCreate({ metadata: { name: "Family" } });
  const itemId = await own.itemCreate({ folderId, content: { title: "Dinner" } });
  const added = await own.memberAdd({
    folderId,
    identifier: "friend",
    permission: { write: false, delete: false, share: false },
  });
  expect(added.fingerprint).toMatch(/^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  expect((await theirs.folderList())[0]).toMatchObject({ id: folderId, invitation: true, owner: false });
  await theirs.memberAccept({ folderId });
  expect((await theirs.itemRead({ itemId })).content).toEqual({ title: "Dinner" });
  await expect(theirs.itemCreate({ folderId, content: { title: "Mine" } })).rejects.toThrow(FolderApiError);
  const members = await own.memberList({ folderId });
  expect(members.map((member) => [member.identifier, member.owner, member.invitation])).toEqual([
    ["owner", true, false],
    ["friend", false, false],
  ]);
  const friendMember = members.find((member) => member.identifier === "friend")!;
  await own.memberSet({
    folderId,
    memberId: friendMember.id,
    permission: { write: true, delete: false, share: false },
  });
  const theirItem = await theirs.itemCreate({ folderId, content: { title: "Mine" } });
  expect((await own.itemRead({ itemId: theirItem })).content).toEqual({ title: "Mine" });
});

test("removing a member rotates the folder key: they lose the folder, and their old key opens nothing new", async () => {
  const { server, owner, friend, client } = await setUp();
  const own = client(owner);
  const theirs = client(friend);
  const folderId = await own.folderCreate({ metadata: { name: "Family" } });
  const itemId = await own.itemCreate({ folderId, content: { title: "Before" } });
  await own.memberAdd({ folderId, identifier: "friend", permission: { write: true, delete: false, share: false } });
  await theirs.memberAccept({ folderId });
  const theirItem = await theirs.itemCreate({ folderId, content: { title: "By the friend" } });
  const oldKey = await theirs.folderKey({ folderId });
  const friendMember = (await own.memberList({ folderId })).find((member) => member.identifier === "friend")!;
  await own.memberRemove({ folderId, memberId: friendMember.id });
  expect(await theirs.folderList()).toEqual([]);
  await expect(theirs.itemRead({ itemId })).rejects.toThrow(FolderApiError);
  const folder = (await own.folderList())[0]!;
  expect(folder).toMatchObject({ generation: 2, rotation: false, metadata: { name: "Family" } });
  expect((await own.itemRead({ itemId: theirItem })).content).toEqual({ title: "By the friend" });
  const entry = server.storedItem(itemId);
  await expect(
    decryptItem({
      version: entry.version,
      folderId,
      folderKey: oldKey,
      generation: 2,
      itemId,
      isTrustedSigner: () => true,
    }),
  ).rejects.toThrow();
  const later = await own.itemCreate({ folderId, content: { title: "After" } });
  const laterEntry = server.storedItem(later);
  await expect(
    decryptItem({
      version: laterEntry.version,
      folderId,
      folderKey: oldKey,
      generation: 2,
      itemId: later,
      isTrustedSigner: () => true,
    }),
  ).rejects.toThrow();
});

test("an agent's Access is a member with its own keys; a folder it makes is its owner's too", async () => {
  const { owner, agent, client } = await setUp();
  const own = client(owner);
  const bot = client(agent);
  const shared = await own.folderCreate({ metadata: { name: "Work" } });
  await own.memberAdd({
    folderId: shared,
    identifier: "agent",
    kind: "access",
    permission: { write: true, delete: true, share: false },
  });
  await bot.memberAccept({ folderId: shared });
  const itemId = await bot.itemCreate({ folderId: shared, content: { title: "Booked by the agent" } });
  expect((await own.itemRead({ itemId })).content).toEqual({ title: "Booked by the agent" });
  const made = await bot.folderCreate({ metadata: { name: "Agent's" } });
  expect((await own.folderList()).map((folder) => folder.id)).toContain(made);
  expect((await own.folderList()).find((folder) => folder.id === made)!.owner).toBe(true);
});

test("moves an item to another folder, rewrapping only its key", async () => {
  const { owner, client } = await setUp();
  const own = client(owner);
  const one = await own.folderCreate({ metadata: { name: "One" } });
  const two = await own.folderCreate({ metadata: { name: "Two" } });
  const itemId = await own.itemCreate({ folderId: one, content: { title: "Moving" } });
  await own.itemMove({ itemId, folderId: two });
  expect(await own.itemRead({ itemId })).toMatchObject({ folderId: two, content: { title: "Moving" } });
  expect((await own.itemList({ folderId: one })).items).toEqual([]);
  await own.folderDelete({ folderId: one });
  expect((await own.folderList()).map((folder) => folder.id)).toEqual([two]);
});

test("refuses what a server changed: another item's ciphertext, a forged wrap", async () => {
  const { server, owner, client } = await setUp();
  const own = client(owner);
  const folderId = await own.folderCreate({ metadata: { name: "Personal" } });
  const one = await own.itemCreate({ folderId, content: { title: "One" } });
  const two = await own.itemCreate({ folderId, content: { title: "Two" } });
  const three = await own.itemCreate({ folderId, content: { title: "Three" } });
  server.swapItemVersions(one, two);
  // One item that fails its check never closes the folder: it is marked, without its content, and the rest open.
  expect(await own.itemRead({ itemId: one })).toEqual({
    id: one,
    folderId,
    deleted: false,
    verified: false,
    signingPublicKey: expect.any(String),
  });
  const page = await own.itemList({ folderId });
  expect(page.items.map((item) => [item.id, item.verified])).toEqual([
    [one, false],
    [two, false],
    [three, true],
  ]);
  expect(page.items.find((item) => item.id === three)).toMatchObject({ content: { title: "Three" } });
  expect(page.items.filter((item) => !item.verified).every((item) => !("content" in item))).toBe(true);
  const fresh = client(owner);
  server.forgeWrap(folderId, "owner");
  await expect(fresh.folderList()).rejects.toThrow();
});

test("an API error carries the status and the server's reason, and a missing member is refused", async () => {
  const { owner, client } = await setUp();
  const own = client(owner);
  const error = await own
    .itemRead({ itemId: "0190a1b2-0000-7000-8000-00000000dead" })
    .catch((caught: unknown) => caught);
  expect(error).toBeInstanceOf(FolderApiError);
  expect(error).toMatchObject({ status: 404, reason: "not-found" });
  const folderId = await own.folderCreate({ metadata: { name: "Personal" } });
  await expect(
    own.memberAdd({ folderId, identifier: "nobody", permission: { write: false, delete: false, share: false } }),
  ).rejects.toMatchObject({
    status: 404,
  });
  await expect(own.folderKey({ folderId: "0190a1b2-0000-7000-8000-00000000beef" })).rejects.toMatchObject({
    status: 404,
  });
});

test("uses the platform's fetch and no token when none is given (cookies in a browser)", async () => {
  const { server, owner } = await setUp();
  const original = globalThis.fetch;
  const seen: (string | null)[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push(new Headers(init?.headers).get("authorization"));
    return server.fetch(input, {
      ...init,
      headers: { ...Object.fromEntries(new Headers(init?.headers)), authorization: `Bearer ${owner.token}` },
    });
  }) as typeof fetch;
  try {
    const own = createFolderClient({ address: ADDRESS, identity: owner.identity });
    expect(await own.folderList()).toEqual([]);
    expect(seen).toEqual([null]);
  } finally {
    globalThis.fetch = original;
  }
});

test("refuses a folder key wrapped by someone who isn't a member", async () => {
  const { server, owner, friend, client } = await setUp();
  const folderId = await client(owner).folderCreate({ metadata: { name: "Personal" } });
  const friendKey = Buffer.from(friend.identity.keypairs.signing.publicKey).toString("base64url");
  const lying = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const response = await server.fetch(input, init);
    if (!String(input).includes("/api/folder/list")) return response;
    const body = (await response.json()) as { folders: { wrap: { signingPublicKey: string } }[] };
    body.folders[0]!.wrap.signingPublicKey = friendKey;
    return new Response(JSON.stringify(body), { status: 200 });
  }) as typeof fetch;
  const fooled = createFolderClient({ address: ADDRESS, token: owner.token, fetch: lying, identity: owner.identity });
  await expect(fooled.folderKey({ folderId })).rejects.toThrow(SignatureError);
});

test("an error without a reason is still an error", async () => {
  const { owner } = await setUp();
  const failing = (async () => new Response("{}", { status: 500 })) as typeof fetch;
  const broken = createFolderClient({ address: ADDRESS, token: owner.token, fetch: failing, identity: owner.identity });
  await expect(broken.folderList()).rejects.toMatchObject({ status: 500, reason: "unknown" });
});

test("a refusal of the account system keeps its reason (banned, narrowed, a stale sign-in, closed)", async () => {
  const { owner } = await setUp();
  for (const refusal of ["prohibition", "authorization", "authentication", "closed"]) {
    const refusing = (async () =>
      new Response(JSON.stringify({ error: "forbidden", reason: refusal }), { status: 403 })) as typeof fetch;
    const refused = createFolderClient({
      address: ADDRESS,
      token: owner.token,
      fetch: refusing,
      identity: owner.identity,
    });
    await expect(refused.folderList()).rejects.toMatchObject({ status: 403, reason: "forbidden", refusal });
  }
  const failing = (async () => new Response("{}", { status: 500 })) as typeof fetch;
  const broken = createFolderClient({ address: ADDRESS, token: owner.token, fetch: failing, identity: owner.identity });
  const error = await broken.folderList().catch((caught: unknown) => caught);
  expect((error as { refusal?: string }).refusal).toBeUndefined();
});

test("sends an item's readable part beside its ciphertext, unencrypted, only when given", async () => {
  const { server, owner, friend, client } = await setUp();
  const own = client(owner);
  const folderId = await own.folderCreate({ metadata: { name: "Personal" } });
  const readable = { startsAt: "2027-01-04T10:00:00Z", endsAt: "2027-01-04T11:00:00Z" };
  const itemId = await own.itemCreate({ folderId, content: { title: "Dentist" }, readable });
  expect(server.storedReadable(itemId)).toEqual(readable);
  expect(JSON.stringify(server.stored())).not.toContain("Dentist");
  const plain = await own.itemCreate({ folderId, content: { title: "Plain" } });
  expect(server.storedReadable(plain)).toBeUndefined();
  await own.itemWrite({ itemId, content: { title: "Dentist (moved)" } });
  expect(server.storedReadable(itemId)).toEqual(readable);
  const moved = { startsAt: "2027-01-05T10:00:00Z", endsAt: "2027-01-05T11:00:00Z" };
  await own.itemWrite({ itemId, content: { title: "Dentist (moved)" }, readable: moved });
  expect(server.storedReadable(itemId)).toEqual(moved);
  expect((await own.itemRead({ itemId })).readable).toEqual(moved);
  expect("readable" in (await own.itemRead({ itemId: plain }))).toBe(false);
  const page = await own.itemList({ folderId });
  expect(page.items.map((item) => item.readable)).toEqual([moved, undefined]);
  expect("readable" in page.items[1]!).toBe(false);
  await own.memberAdd({ folderId, identifier: "friend", permission: { write: false, delete: false, share: false } });
  await client(friend).memberAccept({ folderId });
  await expect(client(friend).itemWrite({ itemId, content: {}, readable: { startsAt: "never" } })).rejects.toThrow(
    FolderApiError,
  );
  expect(server.storedReadable(itemId)).toEqual(moved);
});

test("a folder names who signed the caller's key: the owner for their own folders, the member who invited them otherwise", async () => {
  const { server, owner, friend, client } = await setUp();
  const guest = await server.addAccount("guest");
  const own = client(owner);
  const theirs = client(friend);
  const folderId = await own.folderCreate({ metadata: { name: "Family" } });
  const ownerPrint = await fingerprint({
    encryptionPublicKey: owner.identity.keypairs.encryption.publicKey,
    signingPublicKey: owner.identity.keypairs.signing.publicKey,
  });
  const ownerMember = (await own.memberList({ folderId })).find((member) => member.identifier === "owner")!;
  expect((await own.folderList())[0]!.inviter).toEqual({
    signingPublicKey: encodeBase64Url(owner.identity.keypairs.signing.publicKey),
    fingerprint: ownerPrint,
    memberId: ownerMember.id,
  });
  await own.memberAdd({ folderId, identifier: "friend", permission: { write: true, delete: false, share: true } });
  await theirs.memberAccept({ folderId });
  await theirs.memberAdd({ folderId, identifier: "guest", permission: { write: false, delete: false, share: false } });
  const friendMember = (await own.memberList({ folderId })).find((member) => member.identifier === "friend")!;
  const invited = (await client(guest).folderList())[0]!;
  expect(invited).toMatchObject({ id: folderId, invitation: true });
  expect(invited.inviter).toEqual({
    signingPublicKey: encodeBase64Url(friend.identity.keypairs.signing.publicKey),
    fingerprint: friendMember.fingerprint,
    memberId: friendMember.id,
  });
  expect(invited.inviter.fingerprint).not.toBe(ownerPrint);
  expect((await theirs.folderList())[0]!.inviter).toMatchObject({ fingerprint: ownerPrint, memberId: ownerMember.id });
});

test("a folder's inviter has no member identifier when the server leaves the signer out of the member list", async () => {
  const { server, owner, client } = await setUp();
  const folderId = await client(owner).folderCreate({ metadata: { name: "Personal" } });
  const hiding = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const response = await server.fetch(input, init);
    if (!String(input).includes("/api/folder/member/list")) return response;
    return new Response(JSON.stringify({ members: [] }), { status: 200 });
  }) as typeof fetch;
  const fooled = createFolderClient({ address: ADDRESS, token: owner.token, fetch: hiding, identity: owner.identity });
  const folder = (await fooled.folderList())[0]!;
  expect(folder.id).toBe(folderId);
  expect(folder.inviter).toEqual({
    signingPublicKey: encodeBase64Url(owner.identity.keypairs.signing.publicKey),
    fingerprint: await fingerprint({
      encryptionPublicKey: owner.identity.keypairs.encryption.publicKey,
      signingPublicKey: owner.identity.keypairs.signing.publicKey,
    }),
  });
});

test("one default folder per account: made once, marked in the list, refused as default-exists after", async () => {
  const { server, owner, friend, agent, client } = await setUp();
  const own = client(owner);
  const bot = client(agent);
  const personal = await own.folderCreate({ metadata: { name: "Personal" }, default: true });
  const other = await own.folderCreate({ metadata: { name: "Work" } });
  const refused = await own
    .folderCreate({ metadata: { name: "Personal" }, default: true })
    .catch((caught: unknown) => caught);
  expect(refused).toBeInstanceOf(FolderApiError);
  expect(refused).toMatchObject({ status: 409, reason: "default-exists" });
  await expect(bot.folderCreate({ metadata: { name: "Agent's" }, default: true })).rejects.toMatchObject({
    status: 409,
    reason: "default-exists",
  });
  expect((await own.folderList()).map((folder) => [folder.id, folder.default])).toEqual([
    [personal, true],
    [other, false],
  ]);
  expect((server.stored() as { folders: unknown[] }).folders).toHaveLength(2);
  await own.memberAdd({
    folderId: personal,
    identifier: "friend",
    permission: { write: true, delete: false, share: false },
  });
  expect((await client(friend).folderList())[0]).toMatchObject({ id: personal, default: false });
  await own.folderDelete({ folderId: other });
  expect((await own.folderList()).map((folder) => [folder.id, folder.default])).toEqual([[personal, true]]);
  await own.folderDelete({ folderId: personal });
  const made = await bot.folderCreate({ metadata: { name: "Agent's" }, default: true });
  expect((await own.folderList()).find((folder) => folder.id === made)).toMatchObject({ default: true });
  expect((await bot.folderList())[0]).toMatchObject({ id: made, default: true });
});

test("two default folders made at once leave exactly one", async () => {
  const { owner, client } = await setUp();
  const own = client(owner);
  const results = await Promise.allSettled([
    own.folderCreate({ metadata: { name: "Personal" }, default: true }),
    own.folderCreate({ metadata: { name: "Personal" }, default: true }),
  ]);
  expect(results.map((result) => result.status).sort()).toEqual(["fulfilled", "rejected"]);
  expect((results.find((result) => result.status === "rejected") as PromiseRejectedResult).reason).toMatchObject({
    status: 409,
    reason: "default-exists",
  });
  expect((await own.folderList()).filter((folder) => folder.default)).toHaveLength(1);
});

test("a member's deleted account leaves a rotation: writes wait until folderRotate gives the folder its next key", async () => {
  const { server, owner, friend, agent, client } = await setUp();
  const own = client(owner);
  const folderId = await own.folderCreate({ metadata: { name: "Family" } });
  const itemId = await own.itemCreate({ folderId, content: { title: "Before" } });
  await own.memberAdd({ folderId, identifier: "friend", permission: { write: true, delete: false, share: false } });
  await client(friend).memberAccept({ folderId });
  await own.memberAdd({ folderId, identifier: agent.identity.identifier, kind: "access", permission: NO_PERMISSION });
  const oldKey = await own.folderKey({ folderId });
  server.deleteMember("friend");
  expect((await own.folderList())[0]).toMatchObject({ generation: 1, rotation: true });
  await expect(own.itemCreate({ folderId, content: { title: "Waits" } })).rejects.toThrow(FolderApiError);
  await own.folderRotate({ folderId });
  expect((await own.folderList())[0]).toMatchObject({ generation: 2, rotation: false, metadata: { name: "Family" } });
  expect((await own.memberList({ folderId })).map((member) => member.identifier)).not.toContain("friend");
  expect((await own.itemRead({ itemId })).content).toEqual({ title: "Before" });
  expect(await own.folderKey({ folderId })).not.toEqual(oldKey);
  await own.itemCreate({ folderId, content: { title: "After" } });
  // Nothing pending: the server refuses a second rotation.
  await expect(own.folderRotate({ folderId })).rejects.toThrow(FolderApiError);
});

test("the test server's deleted owner takes the folder; a removed member's account going leaves no rotation", async () => {
  const { server, owner, friend, client } = await setUp();
  const own = client(owner);
  const kept = await own.folderCreate({ metadata: { name: "Kept" } });
  const other = await own.folderCreate({ metadata: { name: "Other" } });
  await own.itemCreate({ folderId: kept, content: { title: "Goes with the owner" } });
  await own.itemCreate({ folderId: other, content: { title: "So does this one" } });
  await own.memberAdd({ folderId: kept, identifier: "friend", permission: NO_PERMISSION });
  const friendMember = (await own.memberList({ folderId: kept })).find((member) => member.identifier === "friend")!;
  await own.memberRemove({ folderId: kept, memberId: friendMember.id });
  server.deleteMember("friend");
  expect((await own.folderList()).map((folder) => folder.rotation)).toEqual([false, false]);
  const theirs = client(friend);
  await expect(theirs.folderList()).rejects.toThrow(FolderApiError);
  server.deleteMember("owner");
  expect(server.stored()).toMatchObject({ folders: [], items: [] });
});

test("a member's deleted account stays an anonymous former member: its items still verify, nothing of it but its public keys", async () => {
  const { server, owner, friend, client } = await setUp();
  const own = client(owner);
  const folderId = await own.folderCreate({ metadata: { name: "Family" } });
  await own.memberAdd({ folderId, identifier: "friend", permission: { write: true, delete: false, share: false } });
  const theirs = client(friend);
  await theirs.memberAccept({ folderId });
  const itemId = await theirs.itemCreate({ folderId, content: { title: "Written by the friend" } });
  const before = (await own.memberList({ folderId })).find((member) => member.identifier === "friend")!;
  server.deleteMember("friend");
  const departed = (await own.memberList({ folderId })).find((member) => member.id === before.id)!;
  expect(departed).toEqual({
    id: before.id,
    kind: "anonymous",
    identifier: null,
    encryptionPublicKey: before.encryptionPublicKey,
    signingPublicKey: before.signingPublicKey,
    permission: NO_PERMISSION,
    owner: false,
    invitation: false,
    former: true,
    fingerprint: before.fingerprint,
  });
  expect((await own.folderList())[0]).toMatchObject({ rotation: true, generation: 1 });
  expect((await own.itemList({ folderId })).items).toMatchObject([
    { id: itemId, verified: true, content: { title: "Written by the friend" } },
  ]);
  await expect(own.itemCreate({ folderId, content: { title: "Waits" } })).rejects.toThrow(FolderApiError);
  await own.folderRotate({ folderId });
  expect(await own.itemRead({ itemId })).toMatchObject({ verified: true, content: { title: "Written by the friend" } });
  await own.itemCreate({ folderId, content: { title: "Resumes" } });
  expect((await own.itemList({ folderId })).items.every((item) => item.verified)).toBe(true);
});
