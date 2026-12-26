import { expect, test } from "vitest";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";
import { signMessage, signedMessage, verifyMessage } from "@sharadox/end-to-end-encryption-web-library/signature";

const hex = (text: string) => Uint8Array.from(text.match(/../g)!.map((pair) => Number.parseInt(pair, 16)));

test("RFC 8032 test 1 (Ed25519) holds for the WebCrypto calls we use", async () => {
  const publicKey = await crypto.subtle.importKey(
    "raw",
    hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const signature = hex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  );
  expect(await crypto.subtle.verify({ name: "Ed25519" }, publicKey, signature, new Uint8Array())).toBe(true);
});

test("signedMessage is unambiguous: fields can't run into each other", () => {
  expect(new TextDecoder().decode(signedMessage("folder-key-wrap", ["a|b", "c"]))).toBe(
    '["sharadox-e2e/v1","folder-key-wrap","a|b","c"]',
  );
  expect(signedMessage("p", ["a|b", "c"])).not.toEqual(signedMessage("p", ["a", "b|c"]));
});

test("signs and verifies; another key, purpose or field fails", async () => {
  const signer = await createKeypairs();
  const signature = await signMessage({ privateKey: signer.signing.privateKey, purpose: "p", fields: ["one", "two"] });
  const base = { publicKey: signer.signing.publicKey, signature, purpose: "p", fields: ["one", "two"] };
  expect(await verifyMessage(base)).toBe(true);
  expect(await verifyMessage({ ...base, purpose: "q" })).toBe(false);
  expect(await verifyMessage({ ...base, fields: ["one", "three"] })).toBe(false);
  expect(await verifyMessage({ ...base, publicKey: (await createKeypairs()).signing.publicKey })).toBe(false);
  expect(await verifyMessage({ ...base, signature: "not base64url!" })).toBe(false);
  expect(await verifyMessage({ ...base, publicKey: new Uint8Array(3) })).toBe(false);
});
