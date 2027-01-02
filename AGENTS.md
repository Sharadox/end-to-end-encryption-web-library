# end-to-end-encryption-web-library: agent guide

Read the workspace guide first, [`../sharadox-tool/AGENTS.md`](https://github.com/Sharadox/sharadox-tool/blob/index/AGENTS.md): its rules are never broken, and its topic files in `../sharadox-tool/agent/topic/` (`library.md` and `engineering-standard.md` here) hold the details. This file holds only what is particular to this repository.

## What it is for

End-to-end encryption for web, server, extension and mobile clients: account keys unlocked by passkey PRF or a recovery phrase, folder keys shared to members' public keys, per-item encryption, an agent client.

## Commands

`pnpm install`, then `pnpm verify` runs every quick check (format, lint, type check, unit tests, build); `ship` runs it before pushing. Also:

- **Test:** `pnpm test:unit` (Vitest, 100% coverage), `pnpm test:benchmark`.
- **Build:** `pnpm build`.
- **Documentation:** `pnpm documentation:build` (`documentation-generate`: `documentation.json`, `llms.txt` and the README from the JSDoc and `source/guide/index.md`; never edit those three by hand, `pnpm lint` fails while they are stale).

## Particular to it

- **Cryptography:** only WebCrypto and `@scure/bip39` (or `@noble/*` where a platform lacks a WebCrypto algorithm); never a primitive of our own. Every ciphertext carries associated data naming its place; every format is versioned (`e2e1`, `p1`) and has a fixed test vector, so it never changes by accident. A new format is a new version, never an edit. Every module tests its failure cases (wrong key, changed byte, other place, untrusted signer).
- **Portable core:** nothing but `device-store` touches browser APIs; everything takes its WebCrypto from `crypto-provider`, so the browser extension and the mobile apps reuse it.
- **An agent's private keys are a credential:** they live only in the newest credentials snapshot and are read from `END_TO_END_ENCRYPTION_PRIVATE_KEY` (`agent-key`), never from or into a file (no `~/.config` key files; owner's rule, 2026-12-28). `agent-key-create` prints them only to a pipe, never a terminal or a log.
- **Never log or return a key or a plaintext** in an error; errors are `DecryptionError` or `SignatureError` without data.
- The design is the workspace plan `plan/2026-12-26-privacy-encryption.md`.

## Specialist

An agent opened here is this repository's specialist (the workspace guide's "Agents and worktrees"): it changes only this repository, ships with `ship`, `check` and `merge`, and reports back to the orchestrator.

## License

Sharadox Open Source License (Licença de Código Aberto Sharadox), version 0.3.0 (`LICENSE.md`; see `license.md`).
