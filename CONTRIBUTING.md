# Contributing

Plico is a small project with one maintainer, so replies may be slow. For a
large change, open an issue first. Features belong in `plico-core`; the command
line (`plico-cli`) stays a thin adapter. The bundle format is meant to stay
stable through 1.x, so a change to it needs a clear reason.

Before opening a pull request, make sure these pass:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Report security problems as described in [`SECURITY.md`](SECURITY.md).

Unless you state otherwise, contributions are licensed under both the MIT and
Apache-2.0 licenses, without additional terms.
