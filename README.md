# Plico

> **Work in progress.** The format, API and command line may change without
> notice, and the code has not been audited. Do not rely on it for anything that
> matters yet.

Plico is a single, self-contained file that protects a document with a
password and detects modification of its protected contents. Each record
currently holds one file. Timestamping is a work-in-progress feature. This repository holds the Rust library (`plico-core`)
and the `plico` command-line tool (`plico-cli`).

## Windows download

To try the command-line tool without installing Rust, download the
`windows-x86_64` zip from the repository's **Releases** page and extract it.
Open a terminal in that folder (double-clicking `plico.exe` only flashes a
window) and run:

```powershell
.\plico.exe --help
.\plico.exe create README.md readme.plico --user alice --media-type text/markdown
.\plico.exe info readme.plico
.\plico.exe extract readme.plico readme.recovered.md
```

The binary is not code-signed, so Windows may warn before running it. To check
the download, compare the output of this command with the `.sha256` file on the
release page:

```powershell
Get-FileHash <downloaded zip> -Algorithm SHA256
```

## Quickstart

Install Rust from <https://rustup.rs/>, then run from this directory:

```bash
cargo build --release
cargo run --release -p plico-cli -- create README.md readme.plico --user alice --media-type text/markdown
cargo run --release -p plico-cli -- info readme.plico
cargo run --release -p plico-cli -- extract readme.plico readme.recovered.md
```

You are prompted for the password. When standard input is not a terminal, the
first line of standard input is used instead. Existing files are never
overwritten by `create`, `extract` or `evidence`.

## Timestamping (work in progress)

> **This feature is not finished. Do not rely on it as proof of anything.** It has
> only been tried against a local test authority, and the tool does not verify
> signatures.

After `cargo build --release` the binary is `target/release/plico`.

```bash
plico timestamp readme.plico --tsa <url of an RFC 3161 authority>
plico evidence  readme.plico tokens/
```

`timestamp` sends the authority only a SHA-256 hash of the encrypted record, and
needs no password. It checks the reply's status, hash and nonce, then adds the
token to the record.

**The tool does not verify the authority's signature or certificates.** Do that
with OpenSSL, using the commitment printed by `evidence` and the authority's CA
certificate:

```bash
openssl ts -verify -digest <commitment> -token_in -in tokens/token-1.der -CAfile <ca.pem>
```

If the authority's own certificate chain needs intermediates, add
`-untrusted <chain.pem>`.

## What it protects

| Property | How |
|---|---|
| Password to key | Argon2id (64 MiB, 3 passes), random salt per record |
| Key wrapping | Random data key, encrypted with XChaCha20-Poly1305 |
| Payload | Encrypted and authenticated in 256 KiB chunks, with an authenticated end marker |
| Metadata | Deterministic CBOR, encrypted and authenticated |
| Extraction | Size and SHA-256 checked against the metadata |
| Timestamps (work in progress) | RFC 3161 tokens over the record commitment, stored but not verified |

Container layout:

```text
header | ROOT_KEY_DERIVATION | KEY_ENVELOPE | PAYLOAD | METADATA | EVIDENCE*
\_______________________ record commitment _______________________/
```

The record commitment is the SHA-256 of everything before the first `EVIDENCE`
section.

A password proves possession of a secret, not identity or authorship.

## Known limitations

- Timestamp sections are not protected by the password. Anyone can add or remove
  them, so a token means nothing until its signature has been verified.
- Record size, and therefore approximate payload size, is visible.
- Keys and passwords are not wiped from memory.
- The CBOR library in use, `serde_cbor`, is no longer maintained.
- The library's `extract` writes data as each chunk authenticates; on error the
  caller must discard the output. The CLI does this for you.

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The timestamp test fixtures in `crates/plico-core/src/record/fixtures/` were
produced with a throwaway OpenSSL authority.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).

## AI assistance

Developed with help from Claude, Anthropic's AI model. See
[`CLAUDE.md`](CLAUDE.md).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
