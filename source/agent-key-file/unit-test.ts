import { expect, test } from "vitest";
import { encodeAgentKeys, readAgentKeys } from "@sharadox/end-to-end-encryption-web-library/agent-key";
import * as deprecated from "@sharadox/end-to-end-encryption-web-library/agent-key-file";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";

test("the old export path is only an alias of agent-key's readAgentKeys, from the environment", async () => {
  expect(Object.keys(deprecated)).toEqual(["readAgentKeys"]);
  expect(deprecated.readAgentKeys).toBe(readAgentKeys);
  const identity = { kind: "access" as const, identifier: "access-1", keypairs: await createKeypairs() };
  const text = encodeAgentKeys({ identity });
  expect(
    deprecated.readAgentKeys("finance-import", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: text } }),
  ).toEqual({ identity });
});
