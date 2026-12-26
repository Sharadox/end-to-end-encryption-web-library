import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import { randomBytes } from "@sharadox/end-to-end-encryption-web-library/random-bytes";
import type {
  Place,
  SymmetricDecryptInput,
  SymmetricEncryptInput,
} from "@sharadox/end-to-end-encryption-web-library/symmetric-encrypt/type";
import { textBytes } from "@sharadox/end-to-end-encryption-web-library/text-bytes";

const VERSION = "e2e1";
const KEY_IDENTIFIER = /^[A-Za-z0-9-]{1,64}$/;
const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

/**
 * The associated data of a ciphertext: the format, its purpose and its place, as a JSON array (unambiguous whatever
 * the ids contain). A ciphertext opens only with the same associated data, so it can't be moved elsewhere unnoticed.
 *
 * @example
 * associatedData({ purpose: "item-content", context: [itemId] });
 */
export function associatedData({ purpose, context }: Place): Uint8Array {
  return textBytes(JSON.stringify(["sharadox-e2e/v1", purpose, ...context]));
}

const subtleKey = async (key: Uint8Array | CryptoKey, use: KeyUsage): Promise<CryptoKey> => {
  if (!(key instanceof Uint8Array)) return key;
  if (key.length !== 32) throw new Error("a key must be 32 bytes");
  return cryptoProvider().subtle.importKey("raw", key as BufferSource, "AES-GCM", false, [use]);
};

/**
 * Encrypts bytes with AES-256-GCM, a fresh random 96-bit nonce and the place's associated data, as
 * `e2e1.<key identifier>.<nonce>.<ciphertext and tag>` (base64url).
 *
 * @example
 * const sealed = await encryptSymmetric({ key, keyIdentifier: "folder-1", plaintext, purpose: "item-key", context: [folderId, "1", itemId] });
 */
export async function encryptSymmetric({
  key,
  keyIdentifier,
  plaintext,
  ...place
}: SymmetricEncryptInput): Promise<string> {
  if (!KEY_IDENTIFIER.test(keyIdentifier)) throw new Error("a key identifier has only letters, digits and hyphens");
  const nonce = randomBytes(NONCE_LENGTH);
  const body = await cryptoProvider().subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: associatedData(place) as BufferSource },
    await subtleKey(key, "encrypt"),
    plaintext as BufferSource,
  );
  return [VERSION, keyIdentifier, encodeBase64Url(nonce), encodeBase64Url(new Uint8Array(body))].join(".");
}

const parse = (sealed: string) => {
  const parts = sealed.split(".");
  const [version, keyIdentifier, nonceText, bodyText] = parts;
  if (parts.length !== 4 || version !== VERSION || !KEY_IDENTIFIER.test(keyIdentifier!)) {
    throw new Error("unknown encrypted format");
  }
  try {
    const nonce = decodeBase64Url(nonceText!);
    const body = decodeBase64Url(bodyText!);
    if (nonce.length !== NONCE_LENGTH || body.length < TAG_LENGTH) throw new Error("short");
    return { keyIdentifier: keyIdentifier!, nonce, body };
  } catch {
    throw new Error("unknown encrypted format");
  }
};

/**
 * The key identifier written in a ciphertext, to pick the key that opens it.
 *
 * @example
 * readSealedKeyIdentifier("e2e1.folder-3.…"); // "folder-3"
 */
export function readSealedKeyIdentifier(sealed: string): string {
  return parse(sealed).keyIdentifier;
}

/**
 * Opens what `encryptSymmetric` made. Throws `DecryptionError` for a wrong key, any changed byte, or another place.
 *
 * @example
 * const plaintext = await decryptSymmetric({ key, sealed, purpose: "item-key", context: [folderId, "1", itemId] });
 */
export async function decryptSymmetric({ key, sealed, ...place }: SymmetricDecryptInput): Promise<Uint8Array> {
  const { nonce, body } = parse(sealed);
  const subtle = await subtleKey(key, "decrypt");
  try {
    const plaintext = await cryptoProvider().subtle.decrypt(
      { name: "AES-GCM", iv: nonce as BufferSource, additionalData: associatedData(place) as BufferSource },
      subtle,
      body as BufferSource,
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new DecryptionError();
  }
}
