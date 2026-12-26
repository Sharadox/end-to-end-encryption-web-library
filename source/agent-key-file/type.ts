import type { FolderIdentity } from "@sharadox/end-to-end-encryption-web-library/folder-client/type";

/** An agent's profile: who it is, its keys, and the product it talks to. */
export type AgentProfile = { identity: FolderIdentity; address?: string };

/** Where to look: the environment (`XDG_CONFIG_HOME`, `END_TO_END_ENCRYPTION_PRIVATE_KEY`) and the home folder. */
export type AgentKeyFileOptions = { environment?: Record<string, string | undefined>; home?: string };
