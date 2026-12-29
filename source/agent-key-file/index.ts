/**
 * @deprecated Use `@sharadox/end-to-end-encryption-web-library/agent-key`. This old export path stays only as an
 * alias of its `readAgentKeys`, which reads the keys from `END_TO_END_ENCRYPTION_PRIVATE_KEY` alone: agents' key
 * files are gone (no credential in any file but the credentials snapshot).
 * @module
 */
export { readAgentKeys } from "@sharadox/end-to-end-encryption-web-library/agent-key";
