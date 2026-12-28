import { createAccount } from "@sharadox/end-to-end-encryption-web-library/account-key";
import { encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { FOLDER_API_PATH } from "@sharadox/end-to-end-encryption-web-library/folder-api";
import type {
  FolderApiBody,
  FolderPermission,
  ItemEntry,
  MemberIdentity,
} from "@sharadox/end-to-end-encryption-web-library/folder-api/type";
import type { FolderMetadataSealed } from "@sharadox/end-to-end-encryption-web-library/item-encrypt/type";
import type { Keypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create/type";
import type {
  TestFolderServer,
  TestFolderUser,
} from "@sharadox/end-to-end-encryption-web-library/test-folder-server/type";

type Wrap = { wrappedKey: string; signature: string; signer: MemberIdentity };
type Member = MemberIdentity & {
  id: string;
  permission: FolderPermission;
  owner: boolean;
  invitation: boolean;
  former: boolean;
  /** Its account or Access was deleted: listed with its public keys only (kept here under its old identity). */
  anonymous?: true;
  wrap?: Wrap;
};
type Folder = { id: string; generation: number; metadata: FolderMetadataSealed; rotation: boolean; members: Member[] };
type Item = ItemEntry & { order: number };

class Answer extends Error {
  readonly status: number;
  readonly reason: string;

  constructor(status: number, reason: string) {
    super(reason);
    this.status = status;
    this.reason = reason;
  }
}

const ALL: FolderPermission = { write: true, delete: true, share: true };
const NONE: FolderPermission = { write: false, delete: false, share: false };
const ROUTES = Object.fromEntries(Object.entries(FOLDER_API_PATH).map(([route, path]) => [path, route]));

/**
 * An in-memory server of the folder API, with the same permission rules the real folder library enforces, for
 * testing clients (this library's `folder-client`, a product's screens) without a database. It also plays a
 * malicious server (`swapItemVersions`, `forgeWrap`), to test that clients refuse what it changed.
 *
 * @example
 * const server = createTestFolderServer();
 * const owner = await server.addAccount("owner");
 * const client = createFolderClient({ address: "https://calendar.example", token: owner.token, fetch: server.fetch, identity: owner.identity });
 */
export function createTestFolderServer(): TestFolderServer {
  const keys = new Map<string, Keypairs>();
  const accessOwner = new Map<string, string>();
  const tokens = new Map<string, MemberIdentity>();
  const folders = new Map<string, Folder>();
  const items = new Map<string, Item>();
  const readables = new Map<string, unknown>();
  /** Each account's default folder, by the account's identifier. */
  const defaults = new Map<string, string>();
  let counter = 0;
  const key = ({ kind, identifier }: MemberIdentity) => `${kind}:${identifier}`;
  const same = (one: MemberIdentity, two: MemberIdentity) => key(one) === key(two);
  /** The account a caller acts for: its own, or an Access's owner account. */
  const accountOf = (caller: MemberIdentity) =>
    caller.kind === "account" ? caller.identifier : accessOwner.get(caller.identifier)!;

  const addUser = async (identity: MemberIdentity): Promise<TestFolderUser> => {
    const { account } = await createAccount({ accountId: identity.identifier });
    keys.set(key(identity), account.keypairs);
    const token = `token-${identity.identifier}`;
    tokens.set(token, identity);
    return { token, identity: { ...identity, keypairs: account.keypairs } };
  };

  const publicKeys = (identity: MemberIdentity) => {
    const pair = keys.get(key(identity));
    if (!pair) throw new Answer(404, "not-found");
    return {
      encryptionPublicKey: encodeBase64Url(pair.encryption.publicKey),
      signingPublicKey: encodeBase64Url(pair.signing.publicKey),
    };
  };

  const folder = (id: string) => {
    const found = folders.get(id);
    if (!found) throw new Answer(404, "not-found");
    return found;
  };
  const member = (target: Folder, caller: MemberIdentity) =>
    target.members.find((one) => !one.former && same(one, caller));
  const allowed = (target: Folder, caller: MemberIdentity, permission?: keyof FolderPermission, owner = false) => {
    const found = member(target, caller);
    if (!found || found.invitation || (permission && !found.permission[permission]) || (owner && !found.owner))
      throw new Answer(403, "forbidden");
    return found;
  };
  const writable = (target: Folder, generation: number) => {
    if (target.rotation) throw new Answer(409, "rotation");
    if (generation !== target.generation) throw new Answer(409, "conflict");
  };
  const item = (id: string) => {
    const found = items.get(id);
    if (!found) throw new Answer(404, "not-found");
    return found;
  };
  const entry = ({ id, folderId, generation, version, deleted }: Item): ItemEntry => ({
    id,
    folderId,
    generation,
    version,
    deleted,
    ...(readables.has(id) ? { readable: readables.get(id) } : {}),
  });

  const read = (route: string, caller: MemberIdentity, query: URLSearchParams): unknown => {
    if (route === "folder-list") {
      return {
        folders: [...folders.values()].flatMap((target) => {
          const own = member(target, caller);
          if (!own) return [];
          const wrap = own.wrap!;
          return [
            {
              id: target.id,
              generation: target.generation,
              metadata: target.metadata,
              permission: own.permission,
              owner: own.owner,
              rotation: target.rotation,
              invitation: own.invitation,
              default: defaults.get(accountOf(caller)) === target.id,
              wrap: {
                wrappedKey: wrap.wrappedKey,
                signature: wrap.signature,
                signingPublicKey: publicKeys(wrap.signer).signingPublicKey,
              },
            },
          ];
        }),
      };
    }
    if (route === "folder-member-list") {
      const target = folder(query.get("folder")!);
      if (!member(target, caller)) throw new Answer(403, "forbidden");
      return {
        members: target.members.map(({ id, kind, identifier, permission, owner, invitation, former, anonymous }) => ({
          id,
          ...(anonymous ? { kind: "anonymous", identifier: null } : { kind, identifier }),
          permission,
          owner,
          invitation,
          former,
          ...publicKeys({ kind, identifier }),
        })),
      };
    }
    if (route === "item-list") {
      const target = folder(query.get("folder")!);
      allowed(target, caller);
      const all = [...items.values()]
        .filter((one) => one.folderId === target.id)
        .sort((one, two) => one.order - two.order);
      const start = Number(query.get("cursor") ?? 0);
      const limit = Number(query.get("limit") ?? 100);
      const page = all.slice(start, start + limit);
      return { items: page.map(entry), nextCursor: start + limit < all.length ? String(start + limit) : null };
    }
    if (route === "item-read") {
      const found = item(query.get("item")!);
      allowed(folder(found.folderId), caller);
      return entry(found);
    }
    const identifier = query.get("identifier");
    const target: MemberIdentity = identifier
      ? { kind: (query.get("kind") ?? "account") as MemberIdentity["kind"], identifier }
      : {
          kind: "account",
          identifier: accountOf(caller),
        };
    return { ...target, generation: 1, ...publicKeys(target) };
  };

  const change = <Route extends keyof FolderApiBody>(
    route: Route,
    caller: MemberIdentity,
    input: FolderApiBody[Route],
  ): unknown => {
    const body = input as FolderApiBody[keyof FolderApiBody] & Record<string, never>;
    switch (route) {
      case "folder-create": {
        const { id, metadata, wraps, default: isDefault } = body as FolderApiBody["folder-create"];
        if (folders.has(id) || !wraps.some((wrap) => same(wrap, caller))) throw new Answer(409, "conflict");
        const ownerAccount = accountOf(caller);
        if (isDefault && defaults.has(ownerAccount)) throw new Answer(409, "default-exists");
        if (isDefault) defaults.set(ownerAccount, id);
        const members = wraps.map((wrap): Member => ({
          kind: wrap.kind,
          identifier: wrap.identifier,
          id: `member-${(counter += 1)}`,
          permission: ALL,
          owner: wrap.kind === "account" && wrap.identifier === ownerAccount,
          invitation: false,
          former: false,
          wrap: { wrappedKey: wrap.wrappedKey, signature: wrap.signature, signer: caller },
        }));
        folders.set(id, { id, generation: 1, metadata, rotation: false, members });
        return { id };
      }
      case "folder-rename": {
        const { folderId, metadata } = body as FolderApiBody["folder-rename"];
        const target = folder(folderId);
        allowed(target, caller, "share");
        target.metadata = metadata;
        return {};
      }
      case "folder-delete": {
        const target = folder((body as FolderApiBody["folder-delete"]).folderId);
        allowed(target, caller, undefined, true);
        folders.delete(target.id);
        for (const [account, folderId] of defaults) if (folderId === target.id) defaults.delete(account);
        for (const [id, one] of items) if (one.folderId === target.id) items.delete(id);
        return {};
      }
      case "folder-member-add": {
        const {
          folderId,
          member: identity,
          permission,
          wrappedKey,
          signature,
        } = body as FolderApiBody["folder-member-add"];
        const target = folder(folderId);
        allowed(target, caller, "share");
        publicKeys(identity);
        target.members.push({
          ...identity,
          id: `member-${(counter += 1)}`,
          permission,
          owner: false,
          invitation: true,
          former: false,
          wrap: { wrappedKey, signature, signer: caller },
        });
        return {};
      }
      case "folder-member-accept": {
        const own = member(folder((body as FolderApiBody["folder-member-accept"]).folderId), caller)!;
        own.invitation = false;
        return {};
      }
      case "folder-member-set": {
        const { folderId, memberId, permission } = body as FolderApiBody["folder-member-set"];
        const target = folder(folderId);
        allowed(target, caller, "share");
        const found = target.members.find((one) => one.id === memberId);
        if (!found) throw new Answer(404, "not-found");
        found.permission = permission;
        return {};
      }
      case "folder-member-remove": {
        const { folderId, memberId } = body as FolderApiBody["folder-member-remove"];
        const target = folder(folderId);
        allowed(target, caller, "share");
        const removed = target.members.find((one) => one.id === memberId && !one.former);
        if (!removed) throw new Answer(404, "not-found");
        if (removed.owner) throw new Answer(409, "conflict");
        removed.former = true;
        delete removed.wrap;
        target.rotation = true;
        return { generation: target.generation + 1 };
      }
      case "folder-key-rotate": {
        const { folderId, generation, metadata, wraps, items: rewrapped } = body as FolderApiBody["folder-key-rotate"];
        const target = folder(folderId);
        allowed(target, caller, "share");
        const current = target.members.filter((one) => !one.former);
        const inFolder = [...items.values()].filter((one) => one.folderId === folderId);
        const covers =
          wraps.length === current.length &&
          current.every((one) => wraps.some((wrap) => wrap.memberId === one.id)) &&
          inFolder.every((one) => rewrapped.some((wrap) => wrap.itemId === one.id));
        if (!target.rotation || generation !== target.generation + 1 || !covers) throw new Answer(409, "conflict");
        for (const wrap of wraps)
          current.find((one) => one.id === wrap.memberId)!.wrap = {
            wrappedKey: wrap.wrappedKey,
            signature: wrap.signature,
            signer: caller,
          };
        for (const wrap of rewrapped) {
          const found = items.get(wrap.itemId)!;
          found.version = { ...found.version, wrappedKey: wrap.wrappedKey };
          found.generation = generation;
        }
        Object.assign(target, { generation, metadata, rotation: false });
        return {};
      }
      case "item-create": {
        const { id, folderId, generation, version } = body as FolderApiBody["item-create"];
        const target = folder(folderId);
        allowed(target, caller, "write");
        writable(target, generation);
        if (items.has(id)) throw new Answer(409, "conflict");
        items.set(id, { id, folderId, generation, version, deleted: false, order: (counter += 1) });
        if ("readable" in body) readables.set(id, body.readable);
        return { id };
      }
      case "item-write": {
        const { itemId, generation, version } = body as FolderApiBody["item-write"];
        const found = item(itemId);
        const target = folder(found.folderId);
        allowed(target, caller, "write");
        writable(target, generation);
        Object.assign(found, { generation, version });
        if ("readable" in body) readables.set(itemId, body.readable);
        return {};
      }
      case "item-move": {
        const { itemId, folderId, generation, wrappedKey } = body as FolderApiBody["item-move"];
        const found = item(itemId);
        allowed(folder(found.folderId), caller, "write");
        const target = folder(folderId);
        allowed(target, caller, "write");
        writable(target, generation);
        Object.assign(found, { folderId, generation, version: { ...found.version, wrappedKey } });
        return {};
      }
      default: {
        const found = item((body as FolderApiBody["item-delete"]).itemId);
        allowed(folder(found.folderId), caller, "delete");
        found.deleted = route === "item-delete";
        return {};
      }
    }
  };

  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const respond = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    try {
      const token = new Headers(init?.headers).get("authorization")?.replace(/^Bearer /, "");
      const caller = token === undefined ? undefined : tokens.get(token);
      if (!caller) throw new Answer(401, "unauthorized");
      const route = ROUTES[url.pathname];
      if (!route) throw new Answer(404, "not-found");
      if (init?.method !== "POST") return respond(200, read(route, caller, url.searchParams));
      let body: unknown;
      try {
        body = JSON.parse(String(init.body));
      } catch {
        throw new Answer(400, "invalid");
      }
      return respond(200, change(route as keyof FolderApiBody, caller, body as never));
    } catch (error) {
      const answer = error as Answer;
      return respond(answer.status, { error: answer.reason });
    }
  }) as typeof globalThis.fetch;

  return {
    fetch,
    addAccount: (identifier) => addUser({ kind: "account", identifier }),
    addAccess: async (identifier, ownerAccount) => {
      accessOwner.set(identifier, ownerAccount);
      return addUser({ kind: "access", identifier });
    },
    stored: () => ({
      folders: [...folders.values()],
      items: [...items.values()],
      readables: Object.fromEntries(readables),
    }),
    storedItem: (itemId) => entry(item(itemId)),
    storedReadable: (itemId) => {
      item(itemId);
      return readables.get(itemId);
    },
    deleteMember: (identifier) => {
      for (const [token, identity] of tokens) if (identity.identifier === identifier) tokens.delete(token);
      for (const target of [...folders.values()]) {
        const gone = target.members.filter((one) => one.identifier === identifier);
        if (gone.some((one) => one.owner)) {
          folders.delete(target.id);
          for (const one of [...items.values()]) if (one.folderId === target.id) items.delete(one.id);
          continue;
        }
        if (gone.some((one) => !one.former)) target.rotation = true;
        // Kept as an anonymous former member (`0006-member-delete-anonymous`): its public keys only, so the items it
        // signed still verify; no permission, no wrap.
        for (const one of gone) {
          Object.assign(one, { former: true, anonymous: true, permission: { ...NONE }, invitation: false });
          delete one.wrap;
        }
      }
    },
    swapItemVersions: (one, two) => {
      const first = item(one);
      const second = item(two);
      [first.version, second.version] = [second.version, first.version];
    },
    forgeWrap: (folderId, identifier) => {
      const own = folder(folderId).members.find((one) => one.identifier === identifier)!;
      own.wrap = { ...own.wrap!, signature: own.wrap!.signature.split("").reverse().join("") };
    },
  };
}
