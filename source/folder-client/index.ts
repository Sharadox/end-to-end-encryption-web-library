import { uuidVersion7 } from "@sharadox/web-library/identifier/uuid-version-7";
import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { fingerprint } from "@sharadox/end-to-end-encryption-web-library/fingerprint";
import { FOLDER_API_PATH } from "@sharadox/end-to-end-encryption-web-library/folder-api";
import { FolderApiError } from "@sharadox/end-to-end-encryption-web-library/folder-api-error";
import type {
  FolderApiBody,
  FolderEntry,
  ItemEntry,
  ItemPage as ItemEntryPage,
  MemberEntry,
  MemberIdentity,
  PublicKeyEntry,
} from "@sharadox/end-to-end-encryption-web-library/folder-api/type";
import type {
  FolderClient,
  FolderClientOptions,
  FolderInviter,
  Item,
  Member,
  UnverifiedItem,
} from "@sharadox/end-to-end-encryption-web-library/folder-client/type";
import { createFolderKey, openFolderKey, wrapFolderKey } from "@sharadox/end-to-end-encryption-web-library/folder-key";
import {
  decryptFolderMetadata,
  decryptItem,
  encryptFolderMetadata,
  encryptItem,
  rewrapItemKey,
} from "@sharadox/end-to-end-encryption-web-library/item-encrypt";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import { SignatureError } from "@sharadox/end-to-end-encryption-web-library/signature-error";

type Read = "folder-list" | "folder-member-list" | "item-list" | "item-read" | "public-key-read";

/**
 * A client of the folder API (Sharadox Calendar, Sharadox Credentials, any product built on folders) for a browser,
 * a server, an extension, a mobile app or an AI agent: items go in and come out as plain JSON, and every encryption,
 * wrap, signature and check happens inside, with the identity's own keys. The server only ever sees ciphertext,
 * apart from an item's optional `readable` part, which is NOT encrypted (see `itemCreate`).
 *
 * @example
 * const client = createFolderClient({ address: "https://calendar.sharadox.com", token, identity: { kind: "access", identifier: accessId, keypairs } });
 * const folderId = (await client.folderList())[0]!.id;
 * await client.itemCreate({ folderId, content: { title: "Dentist", startsAt: "2027-01-04T10:00:00Z" } });
 */
export function createFolderClient({
  address,
  token,
  fetch: fetcher = globalThis.fetch,
  identity,
}: FolderClientOptions): FolderClient {
  const self: MemberIdentity = { kind: identity.kind, identifier: identity.identifier };
  const ownSigningKey = encodeBase64Url(identity.keypairs.signing.publicKey);
  const signer = {
    signingPublicKey: identity.keypairs.signing.publicKey,
    signingPrivateKey: identity.keypairs.signing.privateKey,
  };
  const memberKeys = {
    ...self,
    encryptionPublicKey: identity.keypairs.encryption.publicKey,
    encryptionPrivateKey: identity.keypairs.encryption.privateKey,
  };

  const request = async <Result>(
    path: string,
    init: RequestInit & { query?: Record<string, string | undefined> } = {},
  ): Promise<Result> => {
    const url = new URL(path, address);
    for (const [name, value] of Object.entries(init.query ?? {}))
      if (value !== undefined) url.searchParams.set(name, value);
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (token) headers.authorization = `Bearer ${token}`;
    const response = await fetcher(url, {
      method: init.method ?? "GET",
      headers,
      body: init.body,
      credentials: "include",
    });
    const body = (await response.json()) as Result & { error?: string; reason?: string };
    if (!response.ok) throw new FolderApiError(response.status, body.error ?? "unknown", body.reason);
    return body;
  };
  const read = <Result>(route: Read, query: Record<string, string | undefined> = {}) =>
    request<Result>(FOLDER_API_PATH[route], { query });
  const change = <Route extends keyof FolderApiBody>(route: Route, body: FolderApiBody[Route]) =>
    request<unknown>(FOLDER_API_PATH[route], { method: "POST", body: JSON.stringify(body) });

  const members = (folderId: string) =>
    read<{ members: MemberEntry[] }>("folder-member-list", { folder: folderId }).then((answer) => answer.members);
  const trusted = async (folderId: string) =>
    new Set([ownSigningKey, ...(await members(folderId)).map((member) => member.signingPublicKey)]);

  const entries = async () => (await read<{ folders: FolderEntry[] }>("folder-list")).folders;
  const entry = async (folderId: string) => {
    const found = (await entries()).find((one) => one.id === folderId);
    if (!found) throw new FolderApiError(404, "not-found");
    return found;
  };
  const open = async (folder: FolderEntry, known?: Set<string>) => {
    const signers =
      folder.wrap.signingPublicKey === ownSigningKey ? new Set([ownSigningKey]) : (known ?? (await trusted(folder.id)));
    if (!signers.has(folder.wrap.signingPublicKey)) throw new SignatureError();
    const folderKey = await openFolderKey({
      wrap: folder.wrap,
      folderId: folder.id,
      generation: folder.generation,
      member: memberKeys,
      signerPublicKey: decodeBase64Url(folder.wrap.signingPublicKey),
    });
    return { folderId: folder.id, folderKey, generation: folder.generation };
  };
  const inviterOf = async (signingPublicKey: string, list: MemberEntry[]): Promise<FolderInviter> => {
    const member = list.find((one) => one.signingPublicKey === signingPublicKey);
    const encryptionPublicKey =
      signingPublicKey === ownSigningKey
        ? identity.keypairs.encryption.publicKey
        : decodeBase64Url(member!.encryptionPublicKey);
    return {
      signingPublicKey,
      fingerprint: await fingerprint({ encryptionPublicKey, signingPublicKey: decodeBase64Url(signingPublicKey) }),
      ...(member ? { memberId: member.id } : {}),
    };
  };
  const decrypt = async (item: ItemEntry, signers?: Set<string>): Promise<Item | UnverifiedItem> => {
    const place = await open(await entry(item.folderId));
    const trust = signers ?? (await trusted(item.folderId));
    let content: unknown;
    try {
      content = await decryptItem({
        version: item.version,
        ...place,
        itemId: item.id,
        isTrustedSigner: (key) => trust.has(key),
      });
    } catch {
      // One item failing its check (SignatureError, DecryptionError, or a version that doesn't even parse) never
      // closes its folder: it is marked, and nothing of it is shown. decryptItem only reads the version it is given.
      const { id, folderId, deleted } = item;
      return { id, folderId, verified: false, deleted, signingPublicKey: item.version.signingPublicKey };
    }
    return {
      id: item.id,
      folderId: item.folderId,
      verified: true,
      content,
      deleted: item.deleted,
      signingPublicKey: item.version.signingPublicKey,
      ...("readable" in item ? { readable: item.readable } : {}),
    };
  };
  const newId = () => uuidVersion7({ random: randomBytes(10) });
  const wrapTo = async (
    folderKey: Uint8Array,
    folderId: string,
    generation: number,
    keys: MemberIdentity & { encryptionPublicKey: string },
  ) =>
    wrapFolderKey({
      folderKey,
      folderId,
      generation,
      member: {
        kind: keys.kind,
        identifier: keys.identifier,
        encryptionPublicKey: decodeBase64Url(keys.encryptionPublicKey),
      },
      signer,
    });
  /** The folder's next generation: a new key for every remaining member, every item's key rewrapped to it. */
  const rotate = async (folderId: string) => {
    const current = await entry(folderId);
    const old = await open(current);
    const signers = await trusted(folderId);
    const metadata = await decryptFolderMetadata({
      sealed: current.metadata,
      ...old,
      isTrustedSigner: (key) => signers.has(key),
    });
    const generation = current.generation + 1;
    const next = { folderId, folderKey: createFolderKey(), generation };
    const wraps = [];
    // Former members (an anonymous one always is) get no key of the next generation.
    const remaining = (await members(folderId)).filter(
      (one): one is MemberEntry & MemberIdentity => !one.former && one.kind !== "anonymous",
    );
    for (const member of remaining)
      wraps.push({ memberId: member.id, ...(await wrapTo(next.folderKey, folderId, generation, member)) });
    const rewrapped = [];
    let cursor: string | undefined;
    do {
      const page = await read<ItemEntryPage>("item-list", { folder: folderId, cursor });
      for (const item of page.items)
        rewrapped.push({
          itemId: item.id,
          wrappedKey: await rewrapItemKey({
            wrappedKey: item.version.wrappedKey,
            itemId: item.id,
            from: old,
            to: next,
          }),
        });
      cursor = page.nextCursor ?? undefined;
    } while (cursor);
    const sealed = await encryptFolderMetadata({ metadata, ...next, signer });
    await change("folder-key-rotate", { folderId, generation, metadata: sealed, wraps, items: rewrapped });
  };

  const client: FolderClient = {
    folderList: async () => {
      const folders = [];
      for (const folder of await entries()) {
        const list = await members(folder.id);
        const signers = new Set([ownSigningKey, ...list.map((member) => member.signingPublicKey)]);
        const place = await open(folder, signers);
        const metadata = await decryptFolderMetadata({
          sealed: folder.metadata,
          ...place,
          isTrustedSigner: (key) => signers.has(key),
        });
        const { id, generation, permission, owner, rotation, invitation } = folder;
        const inviter = await inviterOf(folder.wrap.signingPublicKey, list);
        folders.push({
          id,
          generation,
          metadata,
          permission,
          owner,
          rotation,
          invitation,
          default: folder.default,
          inviter,
        });
      }
      return folders;
    },
    folderCreate: async ({ metadata, default: isDefault }) => {
      const id = newId();
      const folderKey = createFolderKey();
      const recipients: (MemberIdentity & { encryptionPublicKey: string })[] = [
        { ...self, encryptionPublicKey: encodeBase64Url(identity.keypairs.encryption.publicKey) },
      ];
      if (identity.kind === "access") recipients.push(await read<PublicKeyEntry>("public-key-read"));
      const wraps = [];
      for (const recipient of recipients)
        wraps.push({
          kind: recipient.kind,
          identifier: recipient.identifier,
          ...(await wrapTo(folderKey, id, 1, recipient)),
        });
      const sealed = await encryptFolderMetadata({ metadata, folderId: id, folderKey, generation: 1, signer });
      await change("folder-create", { id, metadata: sealed, wraps, ...(isDefault ? { default: true } : {}) });
      return id;
    },
    folderRename: async ({ folderId, metadata }) => {
      const place = await open(await entry(folderId));
      await change("folder-rename", {
        folderId,
        metadata: await encryptFolderMetadata({ metadata, ...place, signer }),
      });
    },
    folderDelete: async ({ folderId }) => {
      await change("folder-delete", { folderId });
    },
    folderKey: async ({ folderId }) => (await open(await entry(folderId))).folderKey,
    memberList: async ({ folderId }) => {
      const list: Member[] = [];
      for (const member of await members(folderId)) {
        const print = await fingerprint({
          encryptionPublicKey: decodeBase64Url(member.encryptionPublicKey),
          signingPublicKey: decodeBase64Url(member.signingPublicKey),
        });
        list.push({ ...member, fingerprint: print });
      }
      return list;
    },
    memberAdd: async ({ folderId, identifier, kind = "account", permission }) => {
      const keys = await read<PublicKeyEntry>("public-key-read", { identifier, kind });
      const place = await open(await entry(folderId));
      const wrap = await wrapTo(place.folderKey, folderId, place.generation, keys);
      await change("folder-member-add", { folderId, member: { kind, identifier }, permission, ...wrap });
      return {
        fingerprint: await fingerprint({
          encryptionPublicKey: decodeBase64Url(keys.encryptionPublicKey),
          signingPublicKey: decodeBase64Url(keys.signingPublicKey),
        }),
      };
    },
    memberAccept: async ({ folderId }) => {
      await change("folder-member-accept", { folderId });
    },
    memberSet: async ({ folderId, memberId, permission }) => {
      await change("folder-member-set", { folderId, memberId, permission });
    },
    memberRemove: async ({ folderId, memberId }) => {
      await change("folder-member-remove", { folderId, memberId });
      await rotate(folderId);
    },
    folderRotate: ({ folderId }) => rotate(folderId),
    itemList: async ({ folderId, cursor, limit }) => {
      const page = await read<ItemEntryPage>("item-list", {
        folder: folderId,
        cursor,
        limit: limit === undefined ? undefined : String(limit),
      });
      const signers = await trusted(folderId);
      const items = [];
      for (const item of page.items) items.push(await decrypt(item, signers));
      return { items, nextCursor: page.nextCursor };
    },
    itemRead: async ({ itemId }) => decrypt(await read<ItemEntry>("item-read", { item: itemId })),
    itemCreate: async ({ folderId, content, readable }) => {
      const id = newId();
      const place = await open(await entry(folderId));
      const version = await encryptItem({ content, ...place, itemId: id, signer });
      await change("item-create", {
        id,
        folderId,
        generation: place.generation,
        version,
        ...(readable === undefined ? {} : { readable }),
      });
      return id;
    },
    itemWrite: async ({ itemId, content, readable }) => {
      const item = await read<ItemEntry>("item-read", { item: itemId });
      const place = await open(await entry(item.folderId));
      await change("item-write", {
        itemId,
        generation: place.generation,
        version: await encryptItem({ content, ...place, itemId, signer }),
        ...(readable === undefined ? {} : { readable }),
      });
    },
    itemMove: async ({ itemId, folderId }) => {
      const item = await read<ItemEntry>("item-read", { item: itemId });
      const from = await open(await entry(item.folderId));
      const to = await open(await entry(folderId));
      const wrappedKey = await rewrapItemKey({ wrappedKey: item.version.wrappedKey, itemId, from, to });
      await change("item-move", { itemId, folderId, generation: to.generation, wrappedKey });
    },
    itemDelete: async ({ itemId }) => {
      await change("item-delete", { itemId });
    },
    itemRestore: async ({ itemId }) => {
      await change("item-restore", { itemId });
    },
  };
  return client;
}
