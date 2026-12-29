import type { AgentKeyOptions, AgentProfile } from "@sharadox/end-to-end-encryption-web-library/agent-key/type";
import { decodeBase64Url, encodeBase64Url } from "@sharadox/end-to-end-encryption-web-library/base-64-url";

/**
 * The environment variable holding an agent's keys. Its value lives only in the newest credentials snapshot
 * (recorded with the credential-manager skill) and reaches a program through `sharadox with-credentials`: never a
 * file of its own.
 */
export const AGENT_PRIVATE_KEY_VARIABLE = "END_TO_END_ENCRYPTION_PRIVATE_KEY";

type KeyPairText = { publicKey: string; privateKey: string };

/**
 * An agent's profile as the one line of text `END_TO_END_ENCRYPTION_PRIVATE_KEY` holds (JSON, keys in base64url).
 * It holds private keys: write it only into a new credentials snapshot, never to a file, a log or a terminal.
 *
 * @example
 * const text = encodeAgentKeys({ identity: { kind: "access", identifier: accessId, keypairs }, address: "https://calendar.sharadox.com" });
 */
export function encodeAgentKeys({ identity, address }: AgentProfile): string {
  const { keypairs } = identity;
  return JSON.stringify({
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
  });
}

const parse = (text: string): unknown => {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
};

/**
 * An agent's profile, read only from `END_TO_END_ENCRYPTION_PRIVATE_KEY` in the environment (never from a file).
 * `profile` names the agent in the error when the variable is missing. Errors never repeat the value.
 *
 * @example
 * // sharadox with-credentials node agent.ts
 * const { identity, address } = readAgentKeys("calendar");
 */
export function readAgentKeys(profile: string, { environment = process.env }: AgentKeyOptions = {}): AgentProfile {
  const text = environment[AGENT_PRIVATE_KEY_VARIABLE];
  if (!text) {
    throw new Error(
      `no keys for the profile ${profile}: set ${AGENT_PRIVATE_KEY_VARIABLE} (run through sharadox with-credentials)`,
    );
  }
  const file = parse(text) as
    (Record<string, unknown> & { encryption?: KeyPairText; signing?: KeyPairText }) | null | undefined;
  if (
    typeof file !== "object" ||
    file === null ||
    (file.kind !== "access" && file.kind !== "account") ||
    typeof file.identifier !== "string" ||
    !file.encryption ||
    !file.signing
  ) {
    throw new Error(`${AGENT_PRIVATE_KEY_VARIABLE} is not an agent's keys`);
  }
  const pair = (keys: KeyPairText) => ({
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
