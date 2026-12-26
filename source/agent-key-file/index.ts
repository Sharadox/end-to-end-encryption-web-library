import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type {
  AgentKeyFileOptions,
  AgentProfile,
} from "@sharadox/end-to-end-encryption-web-library/agent-key-file/type";
import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";

const REPOSITORY = "end-to-end-encryption-web-library";
const PROFILE = /^[a-z0-9]+(-[a-z0-9]+)*$/;

/**
 * Where an agent's profile is kept: `<XDG_CONFIG_HOME or ~/.config>/end-to-end-encryption-web-library/<profile>.json`.
 *
 * @example
 * agentKeyFilePath("calendar"); // "/home/agent/.config/end-to-end-encryption-web-library/calendar.json"
 */
export function agentKeyFilePath(
  profile: string,
  { environment = process.env, home = homedir() }: AgentKeyFileOptions = {},
): string {
  if (!PROFILE.test(profile)) throw new Error("a profile name is lowercase letters, digits and hyphens");
  return join(environment.XDG_CONFIG_HOME ?? join(home, ".config"), REPOSITORY, `${profile}.json`);
}

/**
 * Keeps an agent's identity and keys in its profile file, readable only by its owner (mode 600). Never overwrites
 * existing keys: losing them loses every folder shared with them.
 *
 * @example
 * writeAgentKeys("calendar", { identity: { kind: "access", identifier: accessId, keypairs }, address: "https://calendar.sharadox.com" });
 */
export function writeAgentKeys(
  profile: string,
  { identity, address }: AgentProfile,
  options: AgentKeyFileOptions = {},
): string {
  const path = agentKeyFilePath(profile, options);
  if (existsSync(path)) throw new Error(`the profile ${profile} already has keys`);
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const { keypairs } = identity;
  const file = {
    kind: identity.kind,
    identifier: identity.identifier,
    ...(address === undefined ? {} : { address }),
    encryption: {
      publicKey: encodeBase64Url(keypairs.encryption.publicKey),
      privateKey: encodeBase64Url(keypairs.encryption.privateKey),
    },
    signing: {
      publicKey: encodeBase64Url(keypairs.signing.publicKey),
      privateKey: encodeBase64Url(keypairs.signing.privateKey),
    },
  };
  writeFileSync(path, `${JSON.stringify(file, null, 2)}\n`, { mode: 0o600 });
  return path;
}

/**
 * An agent's profile: from `END_TO_END_ENCRYPTION_PRIVATE_KEY` (the file's text, for agents that keep no files)
 * when set, otherwise from its profile file.
 *
 * @example
 * const { identity, address } = readAgentKeys("calendar");
 */
export function readAgentKeys(profile: string, options: AgentKeyFileOptions = {}): AgentProfile {
  const { environment = process.env } = options;
  const path = agentKeyFilePath(profile, options);
  const text =
    environment.END_TO_END_ENCRYPTION_PRIVATE_KEY ?? (existsSync(path) ? readFileSync(path, "utf8") : undefined);
  if (text === undefined) throw new Error(`no keys for the profile ${profile}: run key-create first`);
  const file = JSON.parse(text) as Record<string, unknown> & {
    encryption?: { publicKey: string; privateKey: string };
    signing?: { publicKey: string; privateKey: string };
  };
  if (
    (file.kind !== "access" && file.kind !== "account") ||
    typeof file.identifier !== "string" ||
    !file.encryption ||
    !file.signing
  ) {
    throw new Error("not an agent key file");
  }
  const pair = (keys: { publicKey: string; privateKey: string }) => ({
    publicKey: decodeBase64Url(keys.publicKey),
    privateKey: decodeBase64Url(keys.privateKey),
  });
  const identity = {
    kind: file.kind as "access" | "account",
    identifier: file.identifier,
    keypairs: { encryption: pair(file.encryption), signing: pair(file.signing) },
  };
  return typeof file.address === "string" ? { identity, address: file.address } : { identity };
}
