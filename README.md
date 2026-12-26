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

### `padding`, `decryption-error`, `signature-error`

- `pad(bytes)`, `unpad(bytes)`.
- `DecryptionError`, `SignatureError`.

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

## Development

`pnpm install`, `pnpm test:unit` (100% coverage, with RFC 5869, RFC 7748, RFC 8032, NIST GCM and BIP39 vectors and
the failure cases), `pnpm lint`, `pnpm type-check`, `pnpm build`, `pnpm verify`.

## License

Sharadox Open Source License: see [LICENSE.md](LICENSE.md).
