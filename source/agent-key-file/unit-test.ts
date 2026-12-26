import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import {
  agentKeyFilePath,
  readAgentKeys,
  writeAgentKeys,
} from "@sharadox/end-to-end-encryption-web-library/agent-key-file";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";

const home = () => mkdtempSync(join(tmpdir(), "agent-key-"));

test("the profile lives in the XDG configuration folder named after the repository", () => {
  expect(agentKeyFilePath("calendar", { environment: {}, home: "/home/agent" })).toBe(
    "/home/agent/.config/end-to-end-encryption-web-library/calendar.json",
  );
  expect(
    agentKeyFilePath("calendar", { environment: { XDG_CONFIG_HOME: "/configuration" }, home: "/home/agent" }),
  ).toBe("/configuration/end-to-end-encryption-web-library/calendar.json");
  expect(() => agentKeyFilePath("../escape", { environment: {}, home: "/home/agent" })).toThrow("a profile name");
});

test("writes the keys readable only by their owner, and reads them back", async () => {
  const folder = home();
  const keypairs = await createKeypairs();
  const profile = {
    identity: { kind: "access" as const, identifier: "access-1", keypairs },
    address: "https://calendar.example",
  };
  const path = writeAgentKeys("calendar", profile, { environment: {}, home: folder });
  expect(statSync(path).mode & 0o777).toBe(0o600);
  expect(readAgentKeys("calendar", { environment: {}, home: folder })).toEqual(profile);
  expect(() => writeAgentKeys("calendar", profile, { environment: {}, home: folder })).toThrow("already has keys");
  expect(readFileSync(path, "utf8")).toContain('"kind": "access"');
});

test("reads the keys from END_TO_END_ENCRYPTION_PRIVATE_KEY first, where an agent can't keep files", async () => {
  const folder = home();
  const keypairs = await createKeypairs();
  writeAgentKeys(
    "calendar",
    { identity: { kind: "access", identifier: "access-1", keypairs } },
    { environment: {}, home: folder },
  );
  const text = readFileSync(agentKeyFilePath("calendar", { environment: {}, home: folder }), "utf8");
  const other = home();
  expect(
    readAgentKeys("calendar", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: text }, home: other }).identity
      .keypairs,
  ).toEqual(keypairs);
});

test("says plainly when there are no keys, or the file isn't one", () => {
  expect(() => readAgentKeys("calendar", { environment: {}, home: home() })).toThrow(
    "no keys for the profile calendar",
  );
  expect(() =>
    readAgentKeys("calendar", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: "{}" }, home: home() }),
  ).toThrow("not an agent key file");
});
