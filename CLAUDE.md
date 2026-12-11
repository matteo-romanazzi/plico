# CLAUDE.md

## AI assistance

This project was developed with help from Claude, Anthropic's AI model. The code
has not been independently audited.

## Project

Plico is a work-in-progress tool that timestamps a file (RFC 3161), packs it as an
ASiC-S container and encrypts it with age (passphrase). It uses standard formats
only.

- `crates/plico-core`: the library. Every feature lives here, including network
  calls and saving files.
- `crates/plico-cli`: command-line tool, a thin adapter over the library. Keep
  features out of it.

## Commands

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Current state

`plico stamp` and `plico verify` work end to end. Timestamping is
work-in-progress: the token's status, hash and nonce are checked, but its
signature and certificate chain are verified (`verify.rs`, on `rustls-webpki`)
at the token's own time. An OCSP answer for the signer certificate is stored and
checked offline (`ocsp.rs`); it may predate the stamp until `plico upgrade`.
Intermediates are not covered. Tried against eight public authorities (see
the README table); SHA-1 and ECDSA-SHA-512 signers are refused.
