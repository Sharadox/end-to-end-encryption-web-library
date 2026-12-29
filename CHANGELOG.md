# Changelog

What changed in each version of `@sharadox/end-to-end-encryption-web-library`, newest first.

## 0.7.0

Agents' keys are a credential: readAgentKeys (now in agent-key) reads them only from END_TO_END_ENCRYPTION_PRIVATE_KEY, with no file fallback, and encodeAgentKeys gives that value. The command's agent-key-create writes no file: it prints the private keys only to a pipe into a new credentials snapshot (it refuses a terminal) and the public half to standard error; agent-key-read and agent-key-register follow, the old key-create, key-show and key-register still run, and --profile is gone. agentKeyFilePath and writeAgentKeys are removed; agent-key-file stays as a deprecated alias of readAgentKeys.

## 0.6.0

One item that fails its check never closes its folder: itemList and itemRead give it as UnverifiedItem (verified: false, no content), every other item as Item with verified: true. A member whose account or Access was deleted is listed as an anonymous former member (kind anonymous, identifier null) with its public keys only, so its items still verify; the test server's deleteMember keeps it so.

## 0.5.1

The test folder server refuses a write during a rotation with the reason rotation, as encrypted-folder-web-library 0.7.0 does.

## 0.5.0

folderRotate gives a folder its next key once a member's account or Access was deleted; the command's folder-rotate does it for agents.

## 0.4.0

FolderApiError carries refusal, the account system's reason on a 403; the command prints it and its help names the folder Authorizations.

## 0.3.0

One default folder per account: folder-create takes default: true (a second refused as 409 default-exists, nothing written), FolderEntry and the client's Folder carry default, folderCreate({ metadata, default? }) passes it through, and the reference server keeps the rule.

## 0.2.0

Every folder from folderList names its inviter: the signing key and fingerprint of whoever signed the caller's folder key, and the member holding that key when the member list shows it.

## 0.1.2

The folder client's itemCreate and itemWrite take an optional readable JSON value, sent beside the ciphertext and NOT encrypted (for what the server must read, like Calendar's event times); the test folder server stores it (storedReadable).

## 0.1.1

The folder client for browsers, servers and AI agents, the folder API's paths and wire types, an in-memory reference server, agents' key files and the end-to-end-encryption command line.

## 0.1.0

The end-to-end encryption core: account keys and keypairs, unlocking by passkey PRF, recovery phrase (24 BIP39 words) or a kept device, folder keys wrapped to members' public keys and signed, per-item encryption with padding and author signatures, key rotation, with RFC and BIP39 test vectors and the failure cases.
