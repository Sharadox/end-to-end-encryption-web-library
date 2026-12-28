import { parseArgs } from "node:util";
import { readAgentKeys, writeAgentKeys } from "@sharadox/end-to-end-encryption-web-library/agent-key-file";
import type { AgentProfile } from "@sharadox/end-to-end-encryption-web-library/agent-key-file/type";
import { encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";
import type { CommandOptions } from "@sharadox/end-to-end-encryption-web-library/command/type";
import { fingerprint } from "@sharadox/end-to-end-encryption-web-library/fingerprint";
import { FolderApiError } from "@sharadox/end-to-end-encryption-web-library/folder-api-error";
import { createFolderClient } from "@sharadox/end-to-end-encryption-web-library/folder-client";
import type { FolderClient } from "@sharadox/end-to-end-encryption-web-library/folder-client/type";
import { createKeypairs } from "@sharadox/end-to-end-encryption-web-library/keypair-create";

const USAGE = `usage: end-to-end-encryption <command> [--profile <name>] [options]
  key-create --identifier <Access id> [--address <product address>]   make this agent's keys (kept in its profile)
  key-show                                                            this agent's public keys and fingerprint
  key-register                                                        send the public keys to the product
  folder-list | folder-create --metadata <json> | folder-accept --folder <id>
  folder-rotate --folder <id>                                         the next key, once a member's account was deleted
  item-list --folder <id> [--cursor <cursor>] | item-read --item <id>
  item-create --folder <id> --content <json> | item-write --item <id> --content <json>
  item-move --item <id> --folder <id> | item-delete --item <id>
The Access token is read from END_TO_END_ENCRYPTION_TOKEN (never an option, so it stays off command lines);
the address from --address, the profile, or END_TO_END_ENCRYPTION_ADDRESS. Every answer is JSON.
A narrowed Access needs the ways it uses of the Actions folder, item, folder-member and account-key (key-register is
account-key create); a refusal answers its reason (prohibition, authorization, authentication, closed).`;

const OPTIONS = {
  profile: { type: "string", default: "default" },
  identifier: { type: "string" },
  address: { type: "string" },
  folder: { type: "string" },
  item: { type: "string" },
  cursor: { type: "string" },
  content: { type: "string" },
  metadata: { type: "string" },
} as const;

const publicHalf = async ({ identity }: AgentProfile) => ({
  kind: identity.kind,
  identifier: identity.identifier,
  encryptionPublicKey: encodeBase64Url(identity.keypairs.encryption.publicKey),
  signingPublicKey: encodeBase64Url(identity.keypairs.signing.publicKey),
  fingerprint: await fingerprint({
    encryptionPublicKey: identity.keypairs.encryption.publicKey,
    signingPublicKey: identity.keypairs.signing.publicKey,
  }),
});

/**
 * The `end-to-end-encryption` command line, for shells and AI agents: an agent's keys, and the folder API through
 * the folder client, every answer one line of JSON. Returns the exit code.
 *
 * @example
 * process.exitCode = await runCommand(process.argv.slice(2), { environment: process.env, output: console.log, error: console.error });
 */
export async function runCommand(
  commandLine: string[],
  { environment, home, fetch, output, error }: CommandOptions,
): Promise<number> {
  try {
    const { positionals, values } = parseArgs({ args: commandLine, allowPositionals: true, options: OPTIONS });
    const [command] = positionals;
    if (!command) throw new Error(USAGE);
    const files = { environment, home };
    const required = (name: keyof typeof OPTIONS) => {
      const value = values[name];
      if (value === undefined) throw new Error(`${command} needs --${name}`);
      return value;
    };
    const json = (name: "content" | "metadata") => JSON.parse(required(name)) as unknown;
    if (command === "key-create") {
      const identity = {
        kind: "access" as const,
        identifier: required("identifier"),
        keypairs: await createKeypairs(),
      };
      const profile = { identity, ...(values.address === undefined ? {} : { address: values.address }) };
      writeAgentKeys(values.profile, profile, files);
      output(JSON.stringify(await publicHalf(profile)));
      return 0;
    }
    const profile = readAgentKeys(values.profile, files);
    if (command === "key-show") {
      output(JSON.stringify(await publicHalf(profile)));
      return 0;
    }
    const token = environment.END_TO_END_ENCRYPTION_TOKEN;
    if (!token) throw new Error("set END_TO_END_ENCRYPTION_TOKEN to the agent's Access token");
    const address = values.address ?? profile.address ?? environment.END_TO_END_ENCRYPTION_ADDRESS;
    if (!address) throw new Error("give the product's address with --address");
    if (command === "key-register") {
      const { encryptionPublicKey, signingPublicKey } = await publicHalf(profile);
      const response = await (fetch ?? globalThis.fetch)(new URL("/api/access/key/set", address), {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ encryptionPublicKey, signingPublicKey }),
      });
      if (!response.ok) throw new Error(`the product refused the keys: ${response.status}`);
      output(JSON.stringify({ registered: true }));
      return 0;
    }
    const client = createFolderClient({ address, token, identity: profile.identity, ...(fetch ? { fetch } : {}) });
    const actions: Record<string, (folder: FolderClient) => Promise<unknown>> = {
      "folder-list": (folder) => folder.folderList(),
      "folder-create": async (folder) => ({ id: await folder.folderCreate({ metadata: json("metadata") }) }),
      "folder-accept": async (folder) =>
        folder.memberAccept({ folderId: required("folder") }).then(() => ({ accepted: true })),
      "folder-rotate": async (folder) =>
        folder.folderRotate({ folderId: required("folder") }).then(() => ({ rotated: true })),
      "item-list": (folder) =>
        folder.itemList({
          folderId: required("folder"),
          ...(values.cursor === undefined ? {} : { cursor: values.cursor }),
        }),
      "item-read": (folder) => folder.itemRead({ itemId: required("item") }),
      "item-create": async (folder) => ({
        id: await folder.itemCreate({ folderId: required("folder"), content: json("content") }),
      }),
      "item-write": async (folder) =>
        folder.itemWrite({ itemId: required("item"), content: json("content") }).then(() => ({ written: true })),
      "item-move": async (folder) =>
        folder.itemMove({ itemId: required("item"), folderId: required("folder") }).then(() => ({ moved: true })),
      "item-delete": async (folder) => folder.itemDelete({ itemId: required("item") }).then(() => ({ deleted: true })),
    };
    const action = actions[command];
    if (!action) throw new Error(`unknown command ${command}\n${USAGE}`);
    output(JSON.stringify(await action(client)));
    return 0;
  } catch (caught) {
    error(
      caught instanceof FolderApiError
        ? [caught.status, caught.reason, caught.refusal].filter(Boolean).join(" ")
        : (caught as Error).message,
    );
    return 1;
  }
}
