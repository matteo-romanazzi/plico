# Contributing

The project is a work in progress.

Before opening a pull request, make sure these pass:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Report security problems as described in [`SECURITY.md`](SECURITY.md).

Unless you state otherwise, contributions are licensed under both the MIT and
Apache-2.0 licenses, without additional terms.
