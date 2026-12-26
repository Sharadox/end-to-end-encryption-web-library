import { decodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import { cryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import type { KeypairUse, Keypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create/type";

const ALGORITHM = { encryption: "X25519", signing: "Ed25519" } as const;
const USAGES: Record<KeypairUse, KeyUsage[]> = { encryption: ["deriveBits"], signing: ["sign", "verify"] };

const create = async (use: KeypairUse) => {
  const subtle = cryptoProvider().subtle;
  const pair = (await subtle.generateKey({ name: ALGORITHM[use] }, true, USAGES[use])) as CryptoKeyPair;
  return {
    publicKey: new Uint8Array(await subtle.exportKey("raw", pair.publicKey)),
    privateKey: new Uint8Array(await subtle.exportKey("pkcs8", pair.privateKey)),
  };
};

/**
 * Makes a new X25519 keypair (others wrap keys to its public half) and a new Ed25519 keypair (signatures), through
 * WebCrypto.
 *
 * @example
 * const keypairs = await createKeypairs();
 */
export async function createKeypairs(): Promise<Keypairs> {
  return { encryption: await create("encryption"), signing: await create("signing") };
}

/**
 * The public key that belongs to a private key (PKCS #8), to check that a stored public key is really its pair.
 *
 * @example
 * const same = equalBytes(await publicKeyFromPrivate("signing", privateKey), publicKey);
 */
export async function publicKeyFromPrivate(use: KeypairUse, privateKey: Uint8Array): Promise<Uint8Array> {
  const subtle = cryptoProvider().subtle;
  const usages: KeyUsage[] = use === "encryption" ? ["deriveBits"] : ["sign"];
  const key = await subtle.importKey("pkcs8", privateKey as BufferSource, { name: ALGORITHM[use] }, true, usages);
  const jwk = await subtle.exportKey("jwk", key);
  return decodeBase64Url(jwk.x!);
}
