import { mkdtempSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { encodeAgentKeys, readAgentKeys } from "@sharadox/end-to-end-encryption-web-library/agent-key";
import { runCommand } from "@sharadox/end-to-end-encryption-web-library/command";
import { createFolderClient } from "@sharadox/end-to-end-encryption-web-library/folder-client";
import { createTestFolderServer } from "@sharadox/end-to-end-encryption-web-library/test-folder-server";

const ADDRESS = "https://calendar.example";

const setUp = async () => {
  const server = createTestFolderServer();
  const owner = await server.addAccount("owner");
  const agent = await server.addAccess("agent", "owner");
  const key = encodeAgentKeys({ identity: agent.identity, address: ADDRESS });
  const lines: unknown[] = [];
  const errors: string[] = [];
  const run = (
    commandLine: string[],
    environment: Record<string, string> = {
      END_TO_END_ENCRYPTION_TOKEN: agent.token,
      END_TO_END_ENCRYPTION_PRIVATE_KEY: key,
    },
  ) =>
    runCommand(commandLine, {
      environment,
      fetch: server.fetch,
      output: (text) => lines.push(JSON.parse(text)),
      error: (text) => errors.push(text),
    });
  const own = createFolderClient({
    address: ADDRESS,
    token: owner.token,
    fetch: server.fetch,
    identity: owner.identity,
  });
  return { server, owner, agent, key, lines, errors, run, own };
};

test("without a command it lists the commands", async () => {
  const { run, errors } = await setUp();
  expect(await run([])).toBe(1);
  expect(errors[0]).toContain("usage: end-to-end-encryption <command>");
  expect(errors[0]).toContain("agent-key-create");
  expect(errors[0]).toContain("item-create");
  expect(errors[0]).not.toContain("--profile");
});

test("agent-key-create writes no file: the private keys go only to a pipe, the public half to the error stream", async () => {
  const home = mkdtempSync(join(tmpdir(), "command-"));
  const outputs: string[] = [];
  const errors: string[] = [];
  expect(
    await runCommand(["agent-key-create", "--identifier", "access-9", "--address", ADDRESS], {
      environment: { HOME: home, XDG_CONFIG_HOME: home },
      outputIsTerminal: false,
      output: (text) => outputs.push(text),
      error: (text) => errors.push(text),
    }),
  ).toBe(0);
  expect(readdirSync(home)).toEqual([]);
  expect(outputs).toHaveLength(1);
  const profile = readAgentKeys("agent", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: outputs[0] } });
  expect(profile).toMatchObject({ identity: { kind: "access", identifier: "access-9" }, address: ADDRESS });
  expect(errors).toHaveLength(1);
  const shown = JSON.parse(errors[0]!) as Record<string, string>;
  expect(shown).toMatchObject({ kind: "access", identifier: "access-9" });
  expect(shown.fingerprint).toMatch(/^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  expect(errors[0]).not.toContain("privateKey");
  const outputsShown: unknown[] = [];
  expect(
    await runCommand(["agent-key-read"], {
      environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: outputs[0] },
      output: (text) => outputsShown.push(JSON.parse(text)),
      error: () => undefined,
    }),
  ).toBe(0);
  expect(outputsShown).toEqual([shown]);
});

test("agent-key-create refuses to print the private keys to a terminal, and the old key-create is its alias", async () => {
  for (const command of ["agent-key-create", "key-create"]) {
    const outputs: string[] = [];
    const errors: string[] = [];
    expect(
      await runCommand([command, "--identifier", "access-9"], {
        environment: {},
        outputIsTerminal: true,
        output: (text) => outputs.push(text),
        error: (text) => errors.push(text),
      }),
    ).toBe(1);
    expect(outputs).toEqual([]);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain("refused to print the private keys to a terminal");
    expect(errors[0]).toContain("END_TO_END_ENCRYPTION_PRIVATE_KEY");
    expect(errors[0]).toContain("credential-manager");
    expect(errors[0]).not.toContain("privateKey");
  }
  const outputs: string[] = [];
  expect(
    await runCommand(["key-create", "--identifier", "access-3"], {
      environment: {},
      output: (text) => outputs.push(text),
      error: () => undefined,
    }),
  ).toBe(0);
  expect(readAgentKeys("agent", { environment: { END_TO_END_ENCRYPTION_PRIVATE_KEY: outputs[0] } })).toMatchObject({
    identity: { identifier: "access-3" },
  });
});

test("reading the keys without END_TO_END_ENCRYPTION_PRIVATE_KEY says to run through sharadox with-credentials", async () => {
  const { run, errors, agent } = await setUp();
  expect(await run(["agent-key-read"], { END_TO_END_ENCRYPTION_TOKEN: agent.token })).toBe(1);
  expect(errors.at(-1)).toContain("set END_TO_END_ENCRYPTION_PRIVATE_KEY (run through sharadox with-credentials)");
  expect(await run(["agent-key-read", "--profile", "calendar"])).toBe(1);
  expect(errors.at(-1)).toContain("--profile");
});

test("agent-key-register sends the public keys to the product with the Access token", async () => {
  const { key } = await setUp();
  const seen: unknown[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push([String(input), new Headers(init?.headers).get("authorization"), JSON.parse(String(init?.body))]);
    return new Response("{}", { status: 200 });
  }) as typeof globalThis.fetch;
  const lines: string[] = [];
  for (const command of ["agent-key-register", "key-register"]) {
    expect(
      await runCommand([command], {
        environment: { END_TO_END_ENCRYPTION_TOKEN: "secret-token", END_TO_END_ENCRYPTION_PRIVATE_KEY: key },
        fetch,
        output: (text) => lines.push(text),
        error: () => undefined,
      }),
    ).toBe(0);
  }
  expect(seen).toHaveLength(2);
  expect(seen[0]).toEqual([
    "https://calendar.example/api/access/key/set",
    "Bearer secret-token",
    { encryptionPublicKey: expect.any(String), signingPublicKey: expect.any(String) },
  ]);
  const failing = (async () =>
    new Response(JSON.stringify({ error: "forbidden" }), { status: 403 })) as typeof globalThis.fetch;
  const errors: string[] = [];
  expect(
    await runCommand(["agent-key-register"], {
      environment: { END_TO_END_ENCRYPTION_TOKEN: "t", END_TO_END_ENCRYPTION_PRIVATE_KEY: key },
      fetch: failing,
      output: () => undefined,
      error: (text) => errors.push(text),
    }),
  ).toBe(1);
  expect(errors[0]).toContain("403");
});

test("key-show is the old name of agent-key-read", async () => {
  const { run, lines } = await setUp();
  expect(await run(["key-show"])).toBe(0);
  expect(await run(["agent-key-read"])).toBe(0);
  expect(lines[0]).toEqual(lines[1]);
});

test("an agent works with folders shared with it, items as JSON", async () => {
  const { run, lines, own } = await setUp();
  const folderId = await own.folderCreate({ metadata: { name: "Work" } });
  await own.memberAdd({
    folderId,
    identifier: "agent",
    kind: "access",
    permission: { write: true, delete: true, share: false },
  });
  expect(await run(["folder-accept", "--folder", folderId])).toBe(0);
  expect(await run(["folder-list"])).toBe(0);
  expect(lines.at(-1)).toMatchObject([{ id: folderId, metadata: { name: "Work" } }]);
  expect(await run(["item-create", "--folder", folderId, "--content", '{"title":"Booked"}'])).toBe(0);
  const { id } = lines.at(-1) as { id: string };
  expect(await run(["item-read", "--item", id])).toBe(0);
  expect(lines.at(-1)).toMatchObject({ id, content: { title: "Booked" } });
  expect(await run(["item-write", "--item", id, "--content", '{"title":"Moved"}'])).toBe(0);
  expect(await run(["item-list", "--folder", folderId])).toBe(0);
  expect(lines.at(-1)).toMatchObject({ items: [{ id, content: { title: "Moved" } }], nextCursor: null });
  expect(await run(["folder-create", "--metadata", '{"name":"Agent"}'])).toBe(0);
  const made = (lines.at(-1) as { id: string }).id;
  expect(await run(["item-move", "--item", id, "--folder", made])).toBe(0);
  expect(await run(["item-delete", "--item", id])).toBe(0);
  expect(await run(["item-list", "--folder", made, "--cursor", "0"])).toBe(0);
  expect(lines.at(-1)).toMatchObject({ items: [{ id, deleted: true }] });
});

test("refuses a missing token, address or option, an unknown command, and content that isn't JSON", async () => {
  const { run, errors, key } = await setUp();
  expect(await run(["folder-list"], { END_TO_END_ENCRYPTION_PRIVATE_KEY: key })).toBe(1);
  expect(errors.at(-1)).toContain("END_TO_END_ENCRYPTION_TOKEN");
  expect(await run(["item-read"])).toBe(1);
  expect(errors.at(-1)).toContain("--item");
  expect(await run(["dance"])).toBe(1);
  expect(errors.at(-1)).toContain("unknown command dance");
  expect(await run(["item-create", "--folder", "f", "--content", "{nope"])).toBe(1);
  expect(await run(["agent-key-create"])).toBe(1);
  expect(errors.at(-1)).toContain("--identifier");
  const bare = encodeAgentKeys({ identity: (await createTestFolderServer().addAccess("x", "y")).identity });
  expect(
    await run(["folder-list"], { END_TO_END_ENCRYPTION_TOKEN: "t", END_TO_END_ENCRYPTION_PRIVATE_KEY: bare }),
  ).toBe(1);
  expect(errors.at(-1)).toContain("--address");
  expect(
    await run(["folder-list"], {
      END_TO_END_ENCRYPTION_TOKEN: "t",
      END_TO_END_ENCRYPTION_ADDRESS: ADDRESS,
      END_TO_END_ENCRYPTION_PRIVATE_KEY: bare,
    }),
  ).toBe(1);
  expect(errors.at(-1)).toContain("401");
});

test("uses the platform's fetch when none is given, and keys without an address", async () => {
  const quiet = { output: () => undefined, error: () => undefined };
  const bare = encodeAgentKeys({ identity: (await createTestFolderServer().addAccess("x", "y")).identity });
  const original = globalThis.fetch;
  const seen: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    seen.push(String(input));
    return new Response(JSON.stringify(String(input).includes("folder") ? { folders: [] } : {}), { status: 200 });
  }) as typeof fetch;
  try {
    const environment = {
      END_TO_END_ENCRYPTION_TOKEN: "t",
      END_TO_END_ENCRYPTION_ADDRESS: ADDRESS,
      END_TO_END_ENCRYPTION_PRIVATE_KEY: bare,
    };
    expect(await runCommand(["agent-key-register"], { environment, ...quiet })).toBe(0);
    expect(await runCommand(["folder-list"], { environment, ...quiet })).toBe(0);
  } finally {
    globalThis.fetch = original;
  }
  expect(seen).toEqual([`${ADDRESS}/api/access/key/set`, `${ADDRESS}/api/folder/list`]);
});

test("a refusal of the account system says its reason", async () => {
  const { key } = await setUp();
  const errors: string[] = [];
  const refusing = (async () =>
    new Response(JSON.stringify({ error: "forbidden", reason: "prohibition" }), {
      status: 403,
    })) as typeof globalThis.fetch;
  expect(
    await runCommand(["folder-list"], {
      environment: { END_TO_END_ENCRYPTION_TOKEN: "t", END_TO_END_ENCRYPTION_PRIVATE_KEY: key },
      fetch: refusing,
      output: () => undefined,
      error: (text) => errors.push(text),
    }),
  ).toBe(1);
  expect(errors.at(-1)).toBe("403 forbidden prohibition");
});

test("an agent that may share gives a folder its next key after a member's account was deleted", async () => {
  const { run, lines, own, server } = await setUp();
  const folderId = await own.folderCreate({ metadata: { name: "Team" } });
  await own.memberAdd({
    folderId,
    identifier: "agent",
    kind: "access",
    permission: { write: true, delete: false, share: true },
  });
  expect(await run(["folder-accept", "--folder", folderId])).toBe(0);
  await server.addAccount("leaves");
  await own.memberAdd({ folderId, identifier: "leaves", permission: { write: false, delete: false, share: false } });
  server.deleteMember("leaves");
  expect(await run(["folder-rotate", "--folder", folderId])).toBe(0);
  expect(lines.at(-1)).toEqual({ rotated: true });
  expect((await own.folderList())[0]).toMatchObject({ generation: 2, rotation: false });
});
