# end-to-end-encryption-web-library: agent guide

The guide for any agent (or person) working in this repository. It is vendor-neutral: an agent product that looks for another file name gets a one-line file pointing here.

## What it is for

End-to-end encryption for web, server, extension and mobile clients: account keys unlocked by passkey PRF or a recovery phrase, folder keys shared to members' public keys, per-item encryption, an agent client.

## Layout

- `source/`: the code, one thing per folder named after it (`index.ts(x)`, with `type.ts`, `index.module.scss`, `unit-test.ts(x)`, `benchmark-test.ts` beside it); imports use the package name (`@sharadox/<repository>/…`), never `@/`
- `source/license/`: the license texts, `portuguese.md` (binding) and `english.md` (translation)
- `.github/`: continuous integration and Dependabot, written by the tool's `workflow-sync` from `Sharadox/git-hub-action-library` (do not edit by hand)
- `.husky/`: the pre-commit hook (lint-staged)
- `.vscode/`: shared editor settings
- `README.md`: purpose, installation, configuration, the full API or setup, examples
- `SECURITY.md`: how to report a vulnerability
- `eslint.config.mjs`, `prettier.config.mjs`, `tsconfig*.json`, `typedoc.json`: the shared configurations
- `package.json`: scripts, dependencies (`@sharadox/*` by caret range once released) and, for packages, the published `files`
- `vitest.config.ts`: unit tests, from `@sharadox/vitest-configuration-web-library` (100% coverage in libraries)
- `LICENSE.md`: the license hub (the license, the copyright notice, which text binds, links to the texts)
- `llms.txt`: this repository summarized for language models
- `distribution/` (not committed): the build that is published

## Commands

- **Install:** `pnpm install` (pnpm is pinned in `package.json`; Node is the current LTS).
- **Test:** `pnpm test:unit` (Vitest, 100% coverage), `pnpm test:benchmark`.
- **Build:** `pnpm build`.
- **Lint:** `pnpm lint`, `pnpm type-check`, `pnpm format:check` (`pnpm format` fixes it).
- **Documentation:** `pnpm documentation:build` (TypeDoc).
- **Every quick check at once:** `pnpm verify` (Turborepo, cached). The tool's `ship` runs it before anything is pushed.

The workspace's `sharadox` program (`node ../sharadox-tool/source/command/entry/index.ts <command>` from here) runs the branch flow: `fetch`, `ship`, `check`, `merge`, `bump`, `chain`.

## Rules

Read the [workspace guide](https://github.com/Sharadox/sharadox-tool/blob/index/AGENTS.md) (`../sharadox-tool/AGENTS.md` in the workspace) first: its rules are never broken. The ones that matter most here:

- **Test first:** write the test, see it fail for the right reason, then write the code.
- **Branch flow:** work on `<feature>.development` (from `origin/development`, after `sharadox fetch end-to-end-encryption-web-library`), then `sharadox ship`, `check`, `merge` into `development`. Never push to `index` or `development`; work reaches `index` (production) only when the owner asks.
- **Names:** American English, no abbreviations, kebab case with acronyms whole (`type-script`, `git-hub`); actions named by their verb, object then verb (`contact-send`, `worktree-create`), never a noun form (see Naming in the workspace guide); one thing per file; folders singular.
- **Secrets:** never printed, never committed; the tool's `with-credentials` gives a command the credentials it needs. Nothing that costs money without the owner's yes.
- **Redirects** are always temporary (307/302).
- Keep it passing every check a real repository passes (100% coverage included).
- **Cryptography:** only WebCrypto and `@scure/bip39` (or `@noble/*` where a platform lacks a WebCrypto algorithm); never a primitive of our own. Every ciphertext carries associated data naming its place; every format is versioned (`e2e1`, `p1`) and has a fixed test vector, so it never changes by accident. A new format is a new version, never an edit. Every module tests its failure cases (wrong key, changed byte, other place, untrusted signer).
- **Portable core:** nothing but `device-store` touches browser APIs; everything takes its WebCrypto from `crypto-provider`, so the browser extension and the mobile apps reuse it.
- **An agent's private keys are a credential:** they live only in the newest credentials snapshot and are read from `END_TO_END_ENCRYPTION_PRIVATE_KEY` (`agent-key`), never from or into a file (no `~/.config` key files; owner's rule, 2026-12-28). `agent-key-create` prints them only to a pipe, never a terminal or a log.
- **Never log or return a key or a plaintext** in an error; errors are `DecryptionError` or `SignatureError` without data.
- The design is the workspace plan `plan/2026-12-26-privacy-encryption.md`.
- **License:** Sharadox Open Source License (Licença de Código Aberto Sharadox), version 0.3.0. `LICENSE.md` is the only license file at the root; the texts are in `source/license/`. `package.json` says `"license": "SEE LICENSE IN LICENSE.md"`.

## Specialist agent

An agent opened in this repository is its **specialist**. It takes work from the **orchestrator**, the agent at the workspace root that follows the [workspace guide](https://github.com/Sharadox/sharadox-tool/blob/index/AGENTS.md), and:

1. plans the work here and sends the orchestrator, in one round, anything only the owner can answer;
2. may split the work among **doer** agents, each on its own `<feature>.development` branch (or its own worktree), test first;
3. reviews their work against this file and the workspace guide (tests and coverage, documentation, names, license) and ships it with the tool (`ship`, `check`, `merge`);
4. reports back to the orchestrator: what changed, the pull requests and their checks, the previews, and anything left for the owner.

It changes only this repository: work another repository needs goes back to the orchestrator.
