# AGENTS.md

Instructions for coding agents working on this repository. See
[`CONTRIBUTING.md`](CONTRIBUTING.md) for how to contribute.

## Project

Plico is a work-in-progress tool that timestamps a file (RFC 3161), packs it as an
ASiC-S container and encrypts it with age (passphrase). It uses standard formats
only.

- `crates/plico-core`: the library. Every feature lives here, including network
  calls and saving files.
- `crates/plico-cli`: command-line tool, a thin adapter over the library. Keep
  features out of it.
- `crates/plico-gui`: desktop window (Tauri, TypeScript in `ui/`), also a thin
  adapter. Making and stamping a plico, opening one, sharing a proof and verifying
  one work on real files. Unstamped plicos live only in memory, and the hidden
  example vaults are made up. To run it: `npm ci && npm run build` in the crate,
  then `cargo run -p plico-gui`.

## Commands

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Working rules

- Commit, push, merge, tag or release only when asked to.
- Put features in `plico-core`; the command line and the window only call it.
- In the window, finish one real workflow at a time and keep mock-ups hidden.

## Current state

`share_proof` writes an unencrypted zip of a bundle's files and timestamp, which
`verify_proof` checks without a password.

`stamp`, `write`, `check`, `verify` and `upgrade` work end to end, and files are
streamed. Before accepting a token, Plico checks its status, hash and nonce, then
its signature and certificate chain (`verify.rs`, on `rustls-webpki`) at the
token's own time. OCSP answers for every certificate below the root are stored
and checked offline (`ocsp.rs`); they may predate the stamp until `plico
upgrade`. CRLs are not read, nor the ESS `signingCertificateV2` binding. Tried
against ten public authorities (see `docs/details.md`); SHA-1 and ECDSA-SHA-512
signers are refused. The format may still change before 1.0.
