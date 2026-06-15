# Contributing to ShorStop

ShorStop is a proof of concept, so this guide is intentionally short. The one rule that matters: **all changes land through a reviewed pull request — nothing is pushed straight to `main`.**

## How changes get in

1. Branch off `main` (or fork the repo if you don't have write access).
2. Make your change. Keep the PR small and focused on one thing.
3. Open a pull request against `main`.
4. A code owner (see [`CODEOWNERS`](.github/CODEOWNERS)) reviews it. **Their approval is required** before the PR can merge.
5. Once approved and green, it merges into `main`.

`main` is the protected default branch: direct pushes are blocked, and a code-owner review is mandatory. Don't merge your own PR without an approving review.

## Working on it

The repo has two parts:

- **`libs/mopro`** — Rust workspace (zero-knowledge proving adapters). Build and test with `cargo`.
- **`apps/mobile/shor-stop`** — Expo / React Native app (Node). Install with `npm install`, run with `npx expo`.

Before you open a PR, make sure the code builds, tests pass, and the linter/formatter is clean for whichever part you touched.

## A few expectations

- Write a PR description that says **what** changed and **why**.
- You own everything you submit, including AI-assisted code — if you can't explain a line, don't ship it.
- Take extra care with the high-risk areas: the ZK circuits, cryptography, and any BIP-39 mnemonic / key handling. **Never commit secrets, private keys, or mnemonics.**

That's it. Thanks for contributing.
