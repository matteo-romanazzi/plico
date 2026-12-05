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

There are two kinds of timestamp:

| Kind | What the authority stamps | Password | Stored |
|---|---|---|---|
| Content (default) | SHA-256 of your file | Needed | Encrypted |
| Package (`--package`) | SHA-256 of the encrypted record | Not needed | Readable |

> **Privacy:** a content timestamp sends the authority the plain SHA-256 of your
> file. An authority that already has the file, or can guess it, can recognise
> it.

```bash
plico timestamp readme.plico --tsa <url of an RFC 3161 authority>
plico timestamp readme.plico --tsa <url> --package
```

Both check the reply's status, hash and nonce, then add the token to the record.
A content timestamp first decrypts the file to confirm that it matches the hash
being stamped.

**The tool does not verify the authority's signature or certificates.** Do that
with OpenSSL, using the authority's CA certificate. For content timestamps:

```bash
plico evidence readme.plico tokens/ --content
plico extract  readme.plico readme.recovered.md
openssl ts -verify -data readme.recovered.md -token_in -in tokens/content-token-1.der -CAfile <ca.pem>
```

For package timestamps, use the commitment printed by `evidence`:

```bash
plico evidence readme.plico tokens/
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
| Timestamps (work in progress) | RFC 3161 tokens over the file or the record commitment, stored but not verified |

Container layout:

```text
header | ROOT_KEY_DERIVATION | KEY_ENVELOPE | PAYLOAD | METADATA | timestamps*
\_______________________ record commitment _______________________/
```

The timestamp sections are `EVIDENCE` (package) and `CONTENT_EVIDENCE`
(content, encrypted), in any order. The record commitment is the SHA-256 of
everything before the first of them. Version `v0.1.0` cannot read a record that
holds a content timestamp.

A password proves possession of a secret, not identity or authorship.

## Known limitations

- Anyone can remove timestamp sections, and add package timestamps, without the
  password. A token means nothing until its signature has been verified.
- Package timestamps do not cover content timestamps.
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
