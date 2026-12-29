import { expect, test } from "vitest";
import {
  AGENT_PRIVATE_KEY_VARIABLE,
  encodeAgentKeys,
  readAgentKeys,
} from "@sharadox/end-to-end-encryption-web-library/agent-key";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";

test("the keys are read from END_TO_END_ENCRYPTION_PRIVATE_KEY, the text encodeAgentKeys makes", async () => {
  expect(AGENT_PRIVATE_KEY_VARIABLE).toBe("END_TO_END_ENCRYPTION_PRIVATE_KEY");
  const keypairs = await createKeypairs();
  const profile = {
    identity: { kind: "access" as const, identifier: "access-1", keypairs },
    address: "https://calendar.example",
  };
  const text = encodeAgentKeys(profile);
  expect(text).not.toContain("\n");
  expect(JSON.parse(text)).toMatchObject({ kind: "access", identifier: "access-1", address: profile.address });
  expect(readAgentKeys("calendar", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: text } })).toEqual(profile);
  const bare = { identity: { kind: "account" as const, identifier: "account-1", keypairs } };
  expect(
    readAgentKeys("calendar", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: encodeAgentKeys(bare) } }),
  ).toEqual(bare);
});

test("never reads a file: without the variable it says to run through sharadox with-credentials", () => {
  const environment = { HOME: "/home/agent", XDG_CONFIG_HOME: "/configuration" };
  expect(() => readAgentKeys("calendar", { environment })).toThrow(
    "no keys for the profile calendar: set END_TO_END_ENCRYPTION_PRIVATE_KEY (run through sharadox with-credentials)",
  );
  expect(() => readAgentKeys("calendar", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: "" } })).toThrow(
    "set END_TO_END_ENCRYPTION_PRIVATE_KEY",
  );
});

test("reads process.env when no environment is given", () => {
  const original = process.env.END_TO_END_ENCRYPTION_PRIVATE_KEY;
  delete process.env.END_TO_END_ENCRYPTION_PRIVATE_KEY;
  try {
    expect(() => readAgentKeys("calendar")).toThrow("set END_TO_END_ENCRYPTION_PRIVATE_KEY");
  } finally {
    if (original !== undefined) process.env.END_TO_END_ENCRYPTION_PRIVATE_KEY = original;
  }
});

test("says plainly when the value isn't an agent's keys, without repeating it", () => {
  for (const text of ["{}", '{"kind":"other","identifier":"x"}', '{"kind":"access","identifier":1}', "[]"]) {
    expect(() => readAgentKeys("calendar", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: text } })).toThrow(
      "END_TO_END_ENCRYPTION_PRIVATE_KEY is not an agent's keys",
    );
  }
  let message = "";
  try {
    readAgentKeys("calendar", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: "secret-not-json" } });
  } catch (caught) {
    message = (caught as Error).message;
  }
  expect(message).toBe("END_TO_END_ENCRYPTION_PRIVATE_KEY is not an agent's keys");
});
