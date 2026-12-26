import { afterEach, expect, test } from "vitest";
import { setCryptoProvider } from "@sharadox/end-to-end-encryption-web-library/crypto-provider";
import { DecryptionError } from "@sharadox/end-to-end-encryption-web-library/decryption-error";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";
import { unwrapWithPrivateKey, wrapToPublicKey } from "@sharadox/end-to-end-encryption-web-library/public-key-wrap";

const hex = (text: string) => Uint8Array.from(text.match(/../g)!.map((pair) => Number.parseInt(pair, 16)));
const X25519_PKCS8_PREFIX = hex("302e020100300506032b656e04220420");
const place = { purpose: "folder-key", context: ["folder-1", "1"] };

test("RFC 7748 section 6.1 (X25519) holds for the WebCrypto calls we use", async () => {
  const alicePrivate = await crypto.subtle.importKey(
    "pkcs8",
    new Uint8Array([
      ...X25519_PKCS8_PREFIX,
      ...hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
    ]),
    { name: "X25519" },
    false,
    ["deriveBits"],
  );
  const bobPublic = await crypto.subtle.importKey(
    "raw",
    hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
    { name: "X25519" },
    false,
    [],
  );
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "X25519", public: bobPublic }, alicePrivate, 256),
  );
  expect(shared).toEqual(hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"));
});

test("wraps a key to a public key; only the private key opens it, in the same place", async () => {
  const recipient = await createKeypairs();
  const key = new Uint8Array(32).fill(5);
  const wrapped = await wrapToPublicKey({ key, recipientPublicKey: recipient.encryption.publicKey, ...place });
  expect(wrapped).toMatch(/^p1\.[\w-]{43}\.e2e1\.x25519\./);
  const opened = await unwrapWithPrivateKey({ wrapped, ...recipient.encryption, ...place });
  expect(opened).toEqual(key);

  const other = await createKeypairs();
  await expect(unwrapWithPrivateKey({ wrapped, ...other.encryption, ...place })).rejects.toThrow(DecryptionError);
  await expect(
    unwrapWithPrivateKey({ wrapped, ...recipient.encryption, purpose: "folder-key", context: ["folder-2", "1"] }),
  ).rejects.toThrow(DecryptionError);
  const changedEphemeral = wrapped.replace(/^p1\.(.)/, (_, first: string) => `p1.${first === "A" ? "B" : "A"}`);
  await expect(
    unwrapWithPrivateKey({ wrapped: changedEphemeral, ...recipient.encryption, ...place }),
  ).rejects.toThrow();
});

test("refuses an unknown format and the all-zero (low order) public key", async () => {
  const recipient = await createKeypairs();
  await expect(unwrapWithPrivateKey({ wrapped: "p2.x.y", ...recipient.encryption, ...place })).rejects.toThrow(
    "unknown wrapped key format",
  );
  await expect(
    wrapToPublicKey({ key: new Uint8Array(32), recipientPublicKey: new Uint8Array(32), ...place }),
  ).rejects.toThrow();
});

afterEach(() => setCryptoProvider(undefined));

test("refuses a shared secret of zeros even where the platform doesn't (a low-order point)", async () => {
  const recipient = await createKeypairs();
  const subtle = globalThis.crypto.subtle;
  const zeroing = new Proxy(subtle, {
    get: (target, name) =>
      name === "deriveBits"
        ? async (algorithm: AlgorithmIdentifier, key: CryptoKey, length: number) =>
            (algorithm as { name: string }).name === "X25519"
              ? new ArrayBuffer(32)
              : target.deriveBits(algorithm, key, length)
        : (Reflect.get(target, name) as (...arguments_: unknown[]) => unknown).bind(target),
  });
  setCryptoProvider({
    subtle: zeroing,
    getRandomValues: (bytes: Uint8Array<ArrayBuffer>) => globalThis.crypto.getRandomValues(bytes),
  } as unknown as Crypto);
  await expect(
    wrapToPublicKey({ key: new Uint8Array(32), recipientPublicKey: recipient.encryption.publicKey, ...place }),
  ).rejects.toThrow("a low-order public key");
});

test("refuses a wrap without its ephemeral key", async () => {
  const recipient = await createKeypairs();
  await expect(unwrapWithPrivateKey({ wrapped: "p1", ...recipient.encryption, ...place })).rejects.toThrow(
    "unknown wrapped key format",
  );
});

test("an ephemeral key that isn't one is refused like any wrong data", async () => {
  const recipient = await createKeypairs();
  const wrapped = await wrapToPublicKey({
    key: new Uint8Array(32),
    recipientPublicKey: recipient.encryption.publicKey,
    ...place,
  });
  const broken = wrapped.replace(/^p1\.[\w-]+\./, "p1.AAAA.");
  await expect(unwrapWithPrivateKey({ wrapped: broken, ...recipient.encryption, ...place })).rejects.toThrow(
    DecryptionError,
  );
});
