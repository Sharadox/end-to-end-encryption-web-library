import type {
  AccountKeyRecord,
  AccountKeyResult,
  Signer,
  UnlockedAccount,
} from "@sharadox/end-to-end-encryption-web-library/account-key/type";
import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";
import type { Keypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create/type";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import { decryptSymmetric, encryptSymmetric } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";
import { bytesText, textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

const PURPOSE = "account-private-keys";

const seal = async (
  accountId: string,
  generation: number,
  accountKey: Uint8Array,
  keypairs: Keypairs,
): Promise<AccountKeyResult> => {
  const bundle = {
    encryptionPublicKey: encodeBase64Url(keypairs.encryption.publicKey),
    encryptionPrivateKey: encodeBase64Url(keypairs.encryption.privateKey),
    signingPublicKey: encodeBase64Url(keypairs.signing.publicKey),
    signingPrivateKey: encodeBase64Url(keypairs.signing.privateKey),
  };
  const privateKeyCiphertext = await encryptSymmetric({
    key: accountKey,
    keyIdentifier: `account-${generation}`,
    plaintext: textBytes(JSON.stringify(bundle)),
    purpose: PURPOSE,
    context: [accountId, String(generation)],
  });
  return {
    account: { accountId, generation, accountKey, keypairs },
    record: {
      generation,
      encryptionPublicKey: bundle.encryptionPublicKey,
      signingPublicKey: bundle.signingPublicKey,
      privateKeyCiphertext,
    },
  };
};

/**
 * Sets up an account's end-to-end encryption in its client: a random account key and new keypairs, and the record
 * the server stores (public keys, and the private keys encrypted under the account key). Wrap the account key next
 * with the recovery phrase (required) and a passkey.
 *
 * @example
 * const { account, record } = await createAccount({ accountId });
 */
export async function createAccount({
  accountId,
  generation = 1,
}: {
  accountId: string;
  generation?: number;
}): Promise<AccountKeyResult> {
  return seal(accountId, generation, randomBytes(32), await createKeypairs());
}

/**
 * Opens an account's record with its account key (from a passkey, the recovery phrase or the device), and checks
 * that the record's public keys are the private keys' own, so a server can't swap them.
 *
 * @example
 * const account = await openAccount({ record, accountKey, accountId });
 */
export async function openAccount({
  record,
  accountKey,
  accountId,
}: {
  record: AccountKeyRecord;
  accountKey: Uint8Array;
  accountId: string;
}): Promise<UnlockedAccount> {
  const plaintext = await decryptSymmetric({
    key: accountKey,
    sealed: record.privateKeyCiphertext,
    purpose: PURPOSE,
    context: [accountId, String(record.generation)],
  });
  const bundle = JSON.parse(bytesText(plaintext)) as Record<string, string>;
  if (
    bundle.encryptionPublicKey !== record.encryptionPublicKey ||
    bundle.signingPublicKey !== record.signingPublicKey
  ) {
    throw new Error("the public keys don't match the private keys");
  }
  const keypairs: Keypairs = {
    encryption: {
      publicKey: decodeBase64Url(bundle.encryptionPublicKey),
      privateKey: decodeBase64Url(bundle.encryptionPrivateKey!),
    },
    signing: {
      publicKey: decodeBase64Url(bundle.signingPublicKey),
      privateKey: decodeBase64Url(bundle.signingPrivateKey!),
    },
  };
  return { accountId, generation: record.generation, accountKey, keypairs };
}

/**
 * A new account key for the same keypairs: the new record, and the account whose key every unlock method (passkeys,
 * recovery phrase, devices) must wrap again.
 *
 * @example
 * const { account: rotated, record } = await rotateAccountKey(account);
 */
export async function rotateAccountKey(account: UnlockedAccount): Promise<AccountKeyResult> {
  return seal(account.accountId, account.generation, randomBytes(32), account.keypairs);
}

/**
 * The next generation of keypairs, when a private key may have leaked: rewrap every folder key to the new public key
 * with the old private key, then delete the old generation.
 *
 * @example
 * const { account: next, record } = await replaceAccountKeypairs(account);
 */
export async function replaceAccountKeypairs(account: UnlockedAccount): Promise<AccountKeyResult> {
  return seal(account.accountId, account.generation + 1, account.accountKey, await createKeypairs());
}

/**
 * The signer of an unlocked account, for `wrapFolderKey`, `encryptItem`…
 *
 * @example
 * await encryptItem({ content, ...place, signer: accountSigner(account) });
 */
export function accountSigner(account: UnlockedAccount): Signer {
  return {
    signingPublicKey: account.keypairs.signing.publicKey,
    signingPrivateKey: account.keypairs.signing.privateKey,
  };
}
