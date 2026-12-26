import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import { deriveKey } from "@sharadox/end-to-end-encryption-web-library/key-derive";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";
import type {
  PublicKeyUnwrapInput,
  PublicKeyWrapInput,
} from "@sharadox/end-to-end-encryption-web-library/public-key-wrap/type";
import { decryptSymmetric, encryptSymmetric } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt";
import type { Place } from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt/type";

const VERSION = "p1";

const sharedKey = async (privateKey: Uint8Array, publicKey: Uint8Array, salt: Uint8Array, place: Place) => {
  const subtle = cryptoProvider().subtle;
  const own = await subtle.importKey("pkcs8", privateKey as BufferSource, { name: "X25519" }, false, ["deriveBits"]);
  const other = await subtle.importKey("raw", publicKey as BufferSource, { name: "X25519" }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: other }, own, 256));
  if (shared.every((byte) => byte === 0)) throw new Error("a low-order public key");
  const info = JSON.stringify(["sharadox-e2e/v1", "public-key-wrap", place.purpose, ...place.context]);
  return deriveKey({ input: shared, salt, info });
};

/**
 * Wraps a key to someone's X25519 public key (an ephemeral keypair, X25519, HKDF-SHA-256 over both public keys and
 * the place, then AES-256-GCM): only the holder of the matching private key opens it, and only for the same place.
 * The result is `p1.<ephemeral public key>.<sealed key>`.
 *
 * @example
 * const wrapped = await wrapToPublicKey({ key: folderKey, recipientPublicKey, purpose: "folder-key", context: [folderId, "1", "account", accountId] });
 */
export async function wrapToPublicKey({ key, recipientPublicKey, ...place }: PublicKeyWrapInput): Promise<string> {
  const ephemeral = (await createKeypairs()).encryption;
  const salt = new Uint8Array([...ephemeral.publicKey, ...recipientPublicKey]);
  const wrapKey = await sharedKey(ephemeral.privateKey, recipientPublicKey, salt, place);
  const sealed = await encryptSymmetric({ key: wrapKey, keyIdentifier: "x25519", plaintext: key, ...place });
  return `${VERSION}.${encodeBase64Url(ephemeral.publicKey)}.${sealed}`;
}

/**
 * Opens what `wrapToPublicKey` made, with the recipient's own keypair. Throws `DecryptionError` for another
 * recipient, another place or any change.
 *
 * @example
 * const folderKey = await unwrapWithPrivateKey({ wrapped, ...account.keypairs.encryption, purpose: "folder-key", context });
 */
export async function unwrapWithPrivateKey({
  wrapped,
  publicKey,
  privateKey,
  ...place
}: PublicKeyUnwrapInput): Promise<Uint8Array> {
  const [version, ephemeralText] = wrapped.split(".", 2);
  if (version !== VERSION || !ephemeralText) throw new Error("unknown wrapped key format");
  const sealed = wrapped.slice(version.length + ephemeralText.length + 2);
  let wrapKey: Uint8Array;
  try {
    const ephemeral = decodeBase64Url(ephemeralText);
    wrapKey = await sharedKey(privateKey, ephemeral, new Uint8Array([...ephemeral, ...publicKey]), place);
  } catch {
    throw new DecryptionError();
  }
  return decryptSymmetric({ key: wrapKey, sealed, ...place });
}
