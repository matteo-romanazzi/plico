# Plico

> **Not audited.** Code did not receive an independent audit (yet), development is still active and output format might change without notice.

*Plico* is Italian for a sealed packet of documents. Like a letter, yours is
sealed, with the postmark on the outside: the contents need your password, while
anyone can see the timestamp.

**Prove what you had, and when, without showing it to anyone.** Useful for
ideas, research, contracts and archives.

- **Private:** everything happens on your machine. The timestamp authority only
  sees a salted fingerprint of your file, and the copy Plico saves is encrypted
  with your password.
- **Standard:** a timestamp ([RFC 3161](https://www.rfc-editor.org/rfc/rfc3161))
  in an ASiC-S container, encrypted with [age](https://age-encryption.org/v1).
  `openssl`, `age` and `unzip` can open it, so a proof does not depend on Plico
  still being around.
- **Simple:** the steps you would otherwise do by hand (salt, ask the authority,
  check its reply, collect revocation evidence, package, encrypt) are one command.

## Quickstart

Download the archive for your platform from the
[releases page](https://github.com/matteo-romanazzi/plico/releases) (Windows
x86_64 `.zip`, Linux x86_64 `.tar.gz`), extract it and run `plico --help`.
Check it against the `.sha256` file beside it first. Other platforms: install
[Rust](https://rustup.rs) and run `cargo build --release -p plico-cli`.

```bash
plico stamp idea.txt --tsa digicert           # writes idea.txt.plico
plico check idea.txt.plico                    # the postmark: no password, any file size
plico verify idea.txt.plico                   # decrypt and check everything
plico verify idea.txt.plico --extract out/    # also write the files into out/
plico upgrade idea.txt.plico                  # fetch newer revocation answers, no password
```

`plico providers` lists authorities that need no account, including two
qualified under EU rules. Pick one and give its name: `--tsa digicert`.

More ways to stamp:

```bash
plico stamp contract.pdf photo.jpg --tsa digicert -o case.plico   # several files, one timestamp
plico write --tsa digicert -o idea.txt.plico                      # type a note in your editor
```

You are prompted for the password (when standard input is not a terminal, its
first line is used). Existing files are never overwritten. `stamp` contacts the
authority and the OCSP responders in its certificate chain; `check` and `verify`
contact nothing.

## More

[`docs/details.md`](docs/details.md) covers how it works, checking a result
without Plico, what is inside a bundle, signature and revocation checks, the
authorities tried and the known limitations.

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md). The
code was developed with help from Claude, Anthropic's AI model (see
[`CLAUDE.md`](CLAUDE.md)).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
