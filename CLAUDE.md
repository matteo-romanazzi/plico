# CLAUDE.md

## AI assistance

This project was developed with help from Claude, Anthropic's AI model. The code
has not been independently audited.

## Project

Plico is a work-in-progress, password-protected record container written in
Rust.

- `crates/plico-core`: the library.
- `crates/plico-cli`: command-line tool.

## Commands

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Current state

Records can be created, inspected and extracted. RFC 3161 timestamp tokens can
be requested and stored; their signatures are not verified.
