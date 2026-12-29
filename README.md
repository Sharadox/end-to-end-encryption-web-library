# @sharadox/end-to-end-encryption-web-library

End-to-end encryption for web, server, extension and mobile clients. An account's data is encrypted in the person's
own client, stored on the server as ciphertext, and opened only by the person's passkey (WebAuthn PRF), their
recovery phrase, or a device they kept unlocked. Folders (a calendar, a vault) are shared by wrapping their key to
each member's public key. It is the core of Sharadox Calendar and Sharadox Credentials, and generic: any product can
use it.

The design, the threat model and the reasons are in the workspace plan
[`plan/2026-12-26-privacy-encryption.md`](https://github.com/Sharadox/sharadox-tool/blob/development/plan/2026-12-26-privacy-encryption.md).

## What it protects, and what it doesn't

- **Protected:** everything encrypted with it, against the server, its database and backups, its operators, and
  anyone who obtains them. The server stores only ciphertext, public keys, wraps and signatures.
- **Visible to the server:** that things exist, how many, their size rounded up to a bucket (256, 512, 1 024… bytes),
  when they change, who shares with whom.
- **Not protected:** a compromised client (malware, or a web server that serves altered JavaScript), and a person who
  loses every passkey and their recovery phrase: their data is gone, and nobody can recover it.

## Install

```sh
pnpm add @sharadox/end-to-end-encryption-web-library
```

Node 26 or later on servers and command lines; any current browser (Chrome 133+, Firefox 130+, Safari 17+ for X25519
and Ed25519). No configuration.

## Primitives

Only standard, audited primitives: WebCrypto (`crypto.subtle`) for AES-256-GCM, HKDF-SHA-256, X25519, Ed25519 and
SHA-256, and [`@scure/bip39`](https://github.com/paulmillr/scure-bip39) for the recovery phrase. No home-made
cryptography. The core never touches `window`, `document` or storage; only `device-store` needs a browser's IndexedDB.
A platform without WebCrypto (React Native) passes its own implementation to `setCryptoProvider`.

## Key hierarchy

```
passkey PRF output ─HKDF─┐
recovery phrase ──HKDF───┼─ wraps ─► account key ─ encrypts ─► account private keys (X25519, Ed25519)
device key + server share┘
member's X25519 public key ─ wraps ─► folder key (per generation) ─ wraps ─► item key ─ encrypts ─► item JSON
```

## Formats

- Every value on the wire is base64url without padding.
- A ciphertext is `e2e1.<key identifier>.<nonce>.<ciphertext and tag>` (AES-256-GCM, a random 96-bit nonce), its
  associated data the JSON array `["sharadox-e2e/v1", <purpose>, …<ids of its place>]`, so a ciphertext moved to
  another account, folder, generation or item doesn't open.
- A key wrapped to a public key is `p1.<ephemeral X25519 public key>.<ciphertext>`.
- A signature is Ed25519 over the JSON array `["sharadox-e2e/v1", <purpose>, …<fields>]`.

## API

Every module is imported by its path: `@sharadox/end-to-end-encryption-web-library/<module>`.

### `crypto-provider`

- `setCryptoProvider(crypto: Crypto | undefined): void`: use another WebCrypto implementation (`undefined` for the
  global one).
- `cryptoProvider(): Crypto`: the one in use; throws `no WebCrypto here` when there is none.

### `base-64-url`, `text-bytes`, `random-bytes`

- `encodeBase64Url(bytes)`, `decodeBase64Url(text)` (strict: no padding, one encoding per value).
- `textBytes(text)`, `bytesText(bytes)` (UTF-8, strict).
- `randomBytes(length)`.

### `key-derive`

- `deriveKey({ input, salt, info, length = 32 }): Promise<Uint8Array>`: HKDF-SHA-256.

### `symmetric-encrypt`

- `encryptSymmetric({ key, keyIdentifier, plaintext, purpose, context }): Promise<string>`: `key` is 32 bytes or an
  AES-GCM `CryptoKey`.
- `decryptSymmetric({ key, sealed, purpose, context }): Promise<Uint8Array>`: throws `DecryptionError`.
- `readSealedKeyIdentifier(sealed): string`, `associatedData({ purpose, context }): Uint8Array`.

### `keypair-create`

- `createKeypairs(): Promise<Keypairs>`: `{ encryption, signing }`, each `{ publicKey (raw 32 bytes), privateKey
(PKCS #8) }`.
- `publicKeyFromPrivate(use: "encryption" | "signing", privateKey): Promise<Uint8Array>`.

### `public-key-wrap`

- `wrapToPublicKey({ key, recipientPublicKey, purpose, context }): Promise<string>`.
- `unwrapWithPrivateKey({ wrapped, publicKey, privateKey, purpose, context }): Promise<Uint8Array>`.

### `signature`

- `signMessage({ privateKey, purpose, fields }): Promise<string>`.
- `verifyMessage({ publicKey, signature, purpose, fields }): Promise<boolean>`.
- `signedMessage(purpose, fields): Uint8Array`.

### `fingerprint`

- `fingerprint({ encryptionPublicKey, signingPublicKey }): Promise<string>`: `"3F2A 91C0 …"`, 8 groups of 4, for two
  people to compare.

### `account-key`

- `createAccount({ accountId, generation = 1 }): Promise<{ account, record }>`: a new account key and keypairs. Store
  `record` (`{ generation, encryptionPublicKey, signingPublicKey, privateKeyCiphertext }`); keep `account` in memory.
- `openAccount({ record, accountKey, accountId }): Promise<UnlockedAccount>`: refuses a record whose public keys were
  swapped.
- `rotateAccountKey(account)`: a new account key, the same keypairs (wrap it again with every unlock method).
- `replaceAccountKeypairs(account)`: the next generation's keypairs.
- `accountSigner(account): Signer`.

### `recovery-phrase`

- `createRecoveryPhrase(): string`: 24 BIP39 English words (256 bits).
- `checkRecoveryPhrase(phrase): boolean`, `normalizeRecoveryPhrase(phrase): string`.
- `recoveryPhraseKey(phrase): Promise<Uint8Array>`.
- `wrapAccountKeyWithRecoveryPhrase({ accountKey, phrase, accountId }): Promise<string>`.
- `unwrapAccountKeyWithRecoveryPhrase({ wrappedKey, phrase, accountId }): Promise<Uint8Array>`.

### `passkey-key`

- `PASSKEY_PRF_INPUT`: the PRF input to ask every passkey for (SHA-256 of `sharadox-account-key-v1`).
- `wrapAccountKeyWithPasskey({ accountKey, prfOutput, accountId, passkeyId }): Promise<{ salt, wrappedKey }>`.
- `unwrapAccountKeyWithPasskey({ salt, wrappedKey, prfOutput, accountId, passkeyId }): Promise<Uint8Array>`.

### `device-key`

- `createDeviceKey(): Promise<CryptoKey>`: non-extractable.
- `wrapAccountKeyForDevice({ accountKey, deviceKey, accountId, accessId }): Promise<{ share, wrappedKey }>`: send
  `share` to the server for that Access; keep `wrappedKey` on the device.
- `unwrapAccountKeyOnDevice({ wrappedKey, share, deviceKey, accountId, accessId }): Promise<Uint8Array>`.

### `device-store` (browser)

- `writeDeviceRecord({ accountId, accessId, deviceKey, wrappedKey }, { indexedDB? })`,
  `readDeviceRecord(accountId, { indexedDB? })`, `deleteDeviceRecord(accountId, { indexedDB? })`.

### `folder-key`

- `createFolderKey(): Uint8Array`.
- `folderMember(account): FolderMemberKeypair`.
- `wrapFolderKey({ folderKey, folderId, generation, member: { kind: "account" | "access", identifier,
encryptionPublicKey }, signer }): Promise<{ wrappedKey, signature }>`.
- `openFolderKey({ wrap, folderId, generation, member, signerPublicKey }): Promise<Uint8Array>`: checks the signature
  first (`SignatureError`).

### `item-encrypt`

- `encryptItem({ content, folderId, folderKey, generation, itemId, signer }): Promise<ItemVersion>`:
  `{ wrappedKey, contentCiphertext, signature, signingPublicKey }`.
- `decryptItem({ version, folderId, folderKey, generation, itemId, isTrustedSigner }): Promise<unknown>`.
- `rewrapItemKey({ wrappedKey, itemId, from, to }): Promise<string>`: rotation and moves.
- `encryptFolderMetadata({ metadata, folderId, folderKey, generation, signer })`,
  `decryptFolderMetadata({ sealed, folderId, folderKey, generation, isTrustedSigner })`.

### `folder-api`

- `FOLDER_API_PATH`: the folder API's paths, the same on every product built on folders (`/api/folder/list`,
  `/api/folder/create`, `/api/folder/rename`, `/api/folder/delete`, `/api/folder/member/list|add|accept|set|remove`,
  `/api/folder/key/rotate`, `/api/item/list|read|create|write|move|delete|restore`, `/api/account/public-key/read`).
  Reads are `GET` with query parameters (`folder`, `item`, `cursor`, `limit`, `identifier`, `kind`), changes `POST`
  with the JSON bodies typed in `folder-api/type` (`FolderApiBody`); answers are `FolderEntry`, `MemberEntry`,
  `ItemEntry`, `ItemPage`, `PublicKeyEntry`; refusals are `{ "error": "<reason>" }` with 400, 401, 403, 404 or 409. A
  server implementing it (the folder library) must keep the rules of `test-folder-server`. `item-create` and
  `item-write` take an optional `readable` (any JSON value) that is **not encrypted**: the server hands it to the
  product's own tables in the same transaction as the item; a write without it leaves the stored one as it was.
  `ItemEntry.readable` (optional) is what the server holds of it, returned by `item-list` and `item-read`.
  `folder-create` takes an optional `default: true`: the folder becomes its owner account's **default folder** (the
  one a product opens first, Calendar's "Personal"), at most one per account, enforced by the server even when two
  tabs make it at once; another is refused with `409 { "error": "default-exists" }` and nothing is written.
  `FolderEntry.default` is `true` on the caller's own default folder (an Access sees its owner account's), `false`
  for every other member of it.

### `folder-client`

- `createFolderClient({ address, token?, fetch?, identity: { kind, identifier, keypairs } }): FolderClient`, with
  `folderList` (each `Folder` with `default`), `folderCreate({ metadata, default? })`, `folderRename`, `folderDelete`, `folderKey`, `memberList` (each with its
  `fingerprint`), `memberAdd({ folderId, identifier, kind?, permission })`, `memberAccept`, `memberSet`,
  `memberRemove` (removes, then rotates the folder key: every remaining member gets the next generation, every item
  key is rewrapped), `folderRotate({ folderId })` (the same rotation for a folder whose `rotation` is pending: a
  member's account or Access was deleted, so writes wait until a member who may share runs it; products show a notice
  and run it), `itemList({ folderId, cursor?, limit? })`, `itemRead`, `itemCreate({ folderId, content, readable? })`,
  `itemWrite({ itemId, content, readable? })`, `itemMove`, `itemDelete`, `itemRestore`. Items and metadata are plain JSON in and out; ids are
  UUIDv7 made in the client. A wrap signed by someone who isn't a member, or anything changed in it, is refused
  (`SignatureError`, `DecryptionError`). An item that fails its check (signed by no member's key, or a ciphertext that
  doesn't open) never closes its folder: `itemList` and `itemRead` give it as an `UnverifiedItem` (`verified: false`,
  no `content` or `readable`), every other item as an `Item` with `verified: true`; show it as "Can't Be Verified",
  never anything about its content. A member whose account or Access was deleted stays in `memberList` as
  `kind: "anonymous"`, `identifier: null`, `former: true`, with its public keys only, so the items it signed still
  verify; a refusal of the server is a `FolderApiError` (`status`, `reason`, and `refusal`, the account system's reason on a 403: `prohibition`, `authorization`, `authentication`, `closed`).
- `readable` is **not end-to-end encrypted**: it is sent beside the ciphertext as it is (and `itemList` and
  `itemRead` give it back as each `Item`'s `readable`, unsigned, as the server sent it, left out when there is none), for what the server must
  read (Sharadox Calendar's event times, so it can send reminders). Keep it to that, and show it in the interface
  with the Not Encrypted badge and its reason ("Event times stay readable so we can send your reminders.").
- **One default folder per account:** `folderCreate({ metadata, default: true })` makes the account's default folder
  once; when it already exists (another tab or device made it first) it throws a `FolderApiError` with status 409 and
  reason `default-exists`, and `folderList` finds the one there is by `default`:

  ```ts
  const personal = await client
    .folderCreate({ metadata: { name: "Personal" }, default: true })
    .catch(async (error: unknown) => {
      if (!(error instanceof FolderApiError) || error.reason !== "default-exists") throw error;
      return (await client.folderList()).find((folder) => folder.default)!.id;
    });
  ```

- Trust: a signature is accepted from the identity itself and from the folder's members as the server lists them;
  compare fingerprints to be sure of who they are.
- Each `Folder` from `folderList` carries its `inviter: { signingPublicKey, fingerprint, memberId? }`: **who signed
  your key**, the signer of the caller's own wrap of the folder key (the owner for folders the caller made, the member
  with Share who invited them otherwise, an agent's Access for a folder it made for its owner). The wrap's signature is
  verified against that key before the folder opens, with the same trust rule as above. `fingerprint` is the one
  `memberList` shows (the caller's own keys when the caller signed it); show the inviter by it, for the person to
  compare with the inviter's own. `memberId` is the member holding that signing key, from the member list
  `folderList` reads anyway; it is left out when no member holds it (then look again with `memberList` and a match on
  `signingPublicKey`).

  ```ts
  const [folder] = await client.folderList();
  if (folder.invitation) show(`Invited by the key ${folder.inviter.fingerprint}: compare it with theirs.`);
  ```

### `test-folder-server`

- `createTestFolderServer()`: an in-memory folder API (`fetch`) with the real permission rules (owner, write,
  delete, share, invitations, rotations, one default folder per account), `addAccount(identifier)`, `addAccess(identifier, ownerAccount)`, and a
  malicious server's tricks (`swapItemVersions`, `forgeWrap`) to test that clients refuse them. `stored()`,
  `storedItem(itemId)` and `storedReadable(itemId)` (an item's readable part, `undefined` when none was sent) show
  what it holds.

### `agent-key`

An agent's keys are a credential: they live only in the newest credentials snapshot (recorded with the workspace's
credential-manager skill) and reach a program as the environment variable `END_TO_END_ENCRYPTION_PRIVATE_KEY`,
through `sharadox with-credentials`. Nothing reads or writes a key file.

- `AGENT_PRIVATE_KEY_VARIABLE`: `"END_TO_END_ENCRYPTION_PRIVATE_KEY"`.
- `encodeAgentKeys({ identity, address? }): string`: the one line of JSON that variable holds (keys in base64url).
- `readAgentKeys(profile, { environment? }): AgentProfile`: reads that variable only (`process.env` when no
  environment is given); without it, an error naming the variable and saying to run through
  `sharadox with-credentials`; a value that isn't an agent's keys is refused without repeating it. `profile` only
  names the agent in the error.
- Types (`agent-key/type`): `AgentProfile` (`{ identity, address? }`), `AgentKeyOptions` (`{ environment? }`).

### `agent-key-file` (deprecated)

The old export path, kept only as an alias of `agent-key`'s `readAgentKeys` (environment only, no file), with the
deprecated types `AgentProfile` and `AgentKeyFileOptions`. `agentKeyFilePath` and `writeAgentKeys` are gone. Import
`agent-key` instead.

### `command` (the `end-to-end-encryption` command line)

- `runCommand(commandLine, { environment, fetch?, outputIsTerminal?, output, error }): Promise<number>`.
- `end-to-end-encryption agent-key-create --identifier <Access id> --address https://calendar.sharadox.com` makes the
  agent's keys and writes no file: the private keys (the `END_TO_END_ENCRYPTION_PRIVATE_KEY` value) go to standard
  output, which must be a pipe into a new credentials snapshot (it refuses a terminal), and the public half with its
  fingerprint to standard error. Then, through `sharadox with-credentials`: `agent-key-register` (sends the public
  keys to `/api/access/key/set`), `agent-key-read` (the public keys and fingerprint), `folder-list`, `folder-create
--metadata '{"name":"Work"}'`, `folder-accept --folder <id>`, `folder-rotate --folder <id>`, `item-list --folder <id>`, `item-read --item <id>`,
  `item-create --folder <id> --content '{…}'`, `item-write`, `item-move`, `item-delete`. The keys come only from
  `END_TO_END_ENCRYPTION_PRIVATE_KEY` and the Access token only from `END_TO_END_ENCRYPTION_TOKEN`; every answer is
  one line of JSON. The old names `key-create`, `key-show` and `key-register` still run.

### `padding`, `decryption-error`, `signature-error`, `folder-api-error`

- `pad(bytes)`, `unpad(bytes)`.
- `DecryptionError`, `SignatureError`, `FolderApiError` (`status`, `reason`).

## Examples

Setting up an account (in the person's browser):

```ts
import { createAccount } from "@sharadox/end-to-end-encryption-web-library/account-key";
import {
  createRecoveryPhrase,
  wrapAccountKeyWithRecoveryPhrase,
} from "@sharadox/end-to-end-encryption-web-library/recovery-phrase";

const { account, record } = await createAccount({ accountId });
const phrase = createRecoveryPhrase(); // shown once, confirmed by the person
const recoveryWrap = await wrapAccountKeyWithRecoveryPhrase({ accountKey: account.accountKey, phrase, accountId });
await fetch("/api/account/key/create", { method: "POST", body: JSON.stringify({ record, recoveryWrap }) });
```

Sharing a folder and reading an item:

```ts
import { accountSigner } from "@sharadox/end-to-end-encryption-web-library/account-key";
import {
  createFolderKey,
  folderMember,
  openFolderKey,
  wrapFolderKey,
} from "@sharadox/end-to-end-encryption-web-library/folder-key";
import { decryptItem, encryptItem } from "@sharadox/end-to-end-encryption-web-library/item-encrypt";

const folderKey = createFolderKey();
const wrap = await wrapFolderKey({
  folderKey,
  folderId,
  generation: 1,
  member: otherMember,
  signer: accountSigner(account),
});
const version = await encryptItem({
  content: { title: "Dentist" },
  folderId,
  folderKey,
  generation: 1,
  itemId,
  signer: accountSigner(account),
});

// The other member, in their own client:
const opened = await openFolderKey({ wrap, folderId, generation: 1, member: folderMember(other), signerPublicKey });
const event = await decryptItem({ version, folderId, folderKey: opened, generation: 1, itemId, isTrustedSigner });
```

An AI agent, once its person shared a folder with its Access. The keys are made once and piped straight into a
new credentials snapshot as `END_TO_END_ENCRYPTION_PRIVATE_KEY` (the credential-manager skill: a script reading
standard input writes the labelled block), never into a file or a terminal; the Access token is recorded the same
way as `END_TO_END_ENCRYPTION_TOKEN`:

```sh
end-to-end-encryption agent-key-create --identifier <Access id> --address https://calendar.sharadox.com \
  | node <snapshot script that adds END_TO_END_ENCRYPTION_PRIVATE_KEY from standard input>
sharadox with-credentials end-to-end-encryption agent-key-register
sharadox with-credentials end-to-end-encryption folder-list
sharadox with-credentials end-to-end-encryption item-create --folder <id> --content '{"title":"Dentist"}'
```

## Development

`pnpm install`, `pnpm test:unit` (100% coverage, with RFC 5869, RFC 7748, RFC 8032, NIST GCM and BIP39 vectors and
the failure cases), `pnpm lint`, `pnpm type-check`, `pnpm build`, `pnpm verify`.

## License

Sharadox Open Source License: see [LICENSE.md](LICENSE.md).
