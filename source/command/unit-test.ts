import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test } from "vitest";
import { runCommand } from "@sharadox/end-to-end-encryption-web-library/command";
import { createFolderClient } from "@sharadox/end-to-end-encryption-web-library/folder-client";
import { createTestFolderServer } from "@sharadox/end-to-end-encryption-web-library/test-folder-server";
import { writeAgentKeys } from "@sharadox/end-to-end-encryption-web-library/agent-key-file";

const ADDRESS = "https://calendar.example";

const setUp = async () => {
  const server = createTestFolderServer();
  const owner = await server.addAccount("owner");
  const agent = await server.addAccess("agent", "owner");
  const home = mkdtempSync(join(tmpdir(), "command-"));
  writeAgentKeys("calendar", { identity: agent.identity, address: ADDRESS }, { environment: {}, home });
  const lines: unknown[] = [];
  const errors: string[] = [];
  const run = (
    commandLine: string[],
    environment: Record<string, string> = { END_TO_END_ENCRYPTION_TOKEN: agent.token },
  ) =>
    runCommand(
      commandLine.length > 0 && !commandLine.includes("--profile")
        ? [...commandLine, "--profile", "calendar"]
        : commandLine,
      {
        environment,
        home,
        fetch: server.fetch,
        output: (text) => lines.push(JSON.parse(text)),
        error: (text) => errors.push(text),
      },
    );
  const own = createFolderClient({
    address: ADDRESS,
    token: owner.token,
    fetch: server.fetch,
    identity: owner.identity,
  });
  return { server, owner, agent, home, lines, errors, run, own };
};

test("without a command it lists the commands", async () => {
  const { run, errors } = await setUp();
  expect(await run([])).toBe(1);
  expect(errors[0]).toContain("usage: end-to-end-encryption <command>");
  expect(errors[0]).toContain("item-create");
});

test("key-create makes an agent's keys in its profile and prints only the public half", async () => {
  const { run, lines, home } = await setUp();
  expect(await run(["key-create", "--profile", "other", "--identifier", "access-9", "--address", ADDRESS])).toBe(0);
  const shown = lines[0] as Record<string, string>;
  expect(shown).toMatchObject({ kind: "access", identifier: "access-9" });
  expect(shown.fingerprint).toMatch(/^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  expect(JSON.stringify(shown)).not.toContain("privateKey");
  expect(await run(["key-show", "--profile", "other"])).toBe(0);
  expect(lines[1]).toEqual(shown);
  expect(home).toBeTruthy();
});

test("key-register sends the public keys to the product with the Access token", async () => {
  const { lines } = await setUp();
  const seen: unknown[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push([String(input), new Headers(init?.headers).get("authorization"), JSON.parse(String(init?.body))]);
    return new Response("{}", { status: 200 });
  }) as typeof globalThis.fetch;
  const home = mkdtempSync(join(tmpdir(), "command-"));
  await runCommand(["key-create", "--profile", "calendar", "--identifier", "access-1", "--address", ADDRESS], {
    environment: {},
    home,
    output: () => undefined,
    error: () => undefined,
  });
  expect(
    await runCommand(["key-register", "--profile", "calendar"], {
      environment: { END_TO_END_ENCRYPTION_TOKEN: "secret-token" },
      home,
      fetch,
      output: (text) => lines.push(text),
      error: () => undefined,
    }),
  ).toBe(0);
  expect(seen).toEqual([
    [
      "https://calendar.example/api/access/key/set",
      "Bearer secret-token",
      { encryptionPublicKey: expect.any(String), signingPublicKey: expect.any(String) },
    ],
  ]);
  const failing = (async () =>
    new Response(JSON.stringify({ error: "forbidden" }), { status: 403 })) as typeof globalThis.fetch;
  const errors: string[] = [];
  expect(
    await runCommand(["key-register", "--profile", "calendar"], {
      environment: { END_TO_END_ENCRYPTION_TOKEN: "t" },
      home,
      fetch: failing,
      output: () => undefined,
      error: (text) => errors.push(text),
    }),
  ).toBe(1);
  expect(errors[0]).toContain("403");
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
  const { run, errors, home } = await setUp();
  expect(await run(["folder-list"], {})).toBe(1);
  expect(errors.at(-1)).toContain("END_TO_END_ENCRYPTION_TOKEN");
  expect(await run(["item-read"])).toBe(1);
  expect(errors.at(-1)).toContain("--item");
  expect(await run(["dance"])).toBe(1);
  expect(errors.at(-1)).toContain("unknown command dance");
  expect(await run(["item-create", "--folder", "f", "--content", "{nope"])).toBe(1);
  expect(await run(["key-create", "--profile", "calendar"])).toBe(1);
  expect(errors.at(-1)).toContain("--identifier");
  writeAgentKeys(
    "bare",
    { identity: (await createTestFolderServer().addAccess("x", "y")).identity },
    { environment: {}, home },
  );
  expect(await run(["folder-list", "--profile", "bare"])).toBe(1);
  expect(errors.at(-1)).toContain("--address");
  expect(
    await run(["folder-list", "--profile", "bare"], {
      END_TO_END_ENCRYPTION_TOKEN: "t",
      END_TO_END_ENCRYPTION_ADDRESS: ADDRESS,
    }),
  ).toBe(1);
  expect(errors.at(-1)).toContain("401");
});

test("uses the platform's fetch when none is given, and a profile without an address", async () => {
  const home = mkdtempSync(join(tmpdir(), "command-"));
  const quiet = { output: () => undefined, error: () => undefined };
  expect(
    await runCommand(["key-create", "--profile", "bare", "--identifier", "access-2"], {
      environment: {},
      home,
      ...quiet,
    }),
  ).toBe(0);
  const original = globalThis.fetch;
  const seen: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    seen.push(String(input));
    return new Response(JSON.stringify(String(input).includes("folder") ? { folders: [] } : {}), { status: 200 });
  }) as typeof fetch;
  try {
    const environment = { END_TO_END_ENCRYPTION_TOKEN: "t", END_TO_END_ENCRYPTION_ADDRESS: ADDRESS };
    expect(await runCommand(["key-register", "--profile", "bare"], { environment, home, ...quiet })).toBe(0);
    expect(await runCommand(["folder-list", "--profile", "bare"], { environment, home, ...quiet })).toBe(0);
  } finally {
    globalThis.fetch = original;
  }
  expect(seen).toEqual([`${ADDRESS}/api/access/key/set`, `${ADDRESS}/api/folder/list`]);
});

test("a refusal of the account system says its reason", async () => {
  const { home } = await setUp();
  const errors: string[] = [];
  const refusing = (async () =>
    new Response(JSON.stringify({ error: "forbidden", reason: "prohibition" }), {
      status: 403,
    })) as typeof globalThis.fetch;
  expect(
    await runCommand(["folder-list", "--profile", "calendar"], {
      environment: { END_TO_END_ENCRYPTION_TOKEN: "t" },
      home,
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
