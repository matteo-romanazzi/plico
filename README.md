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

One command adds two timestamps. What they cover is fixed by Plico:

| Order | Token | What the authority stamps | Stored |
|---|---|---|---|
| 1 | Content | SHA-256 of your file | Encrypted |
| 2 | Package | SHA-256 of the record, including the content token | Readable |

> **Privacy:** the authority receives the plain SHA-256 of your file. An
> authority that already has the file, or can guess it, can recognise it.

```bash
plico timestamp readme.plico --tsa <url of an RFC 3161 authority>
plico info      readme.plico
```

`timestamp` asks for the password, takes the file hash from the record's metadata
without decrypting the file, and checks each reply's status, hash and nonce. If either request
fails, the record is left unchanged. `info` lists the attachments and fails if
any is missing, altered, mismatched or unlisted.

**The tool does not verify the authority's signature or certificates.** Do that
with OpenSSL, using the authority's CA certificate. For content timestamps:

```bash
plico evidence readme.plico tokens/ --content
plico extract  readme.plico readme.recovered.md
openssl ts -verify -data readme.recovered.md -token_in -in tokens/content-token-1.der -CAfile <ca.pem>
```

For package timestamps, which need no password, use the hash `evidence` prints
for each token:

```bash
plico evidence readme.plico tokens/
openssl ts -verify -digest <hash> -token_in -in tokens/token-1.der -CAfile <ca.pem>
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
| Timestamps (work in progress) | RFC 3161 tokens over the file and the package, stored but not verified |
| Attachments | Listed in an encrypted manifest, so removal or alteration is detected |

Container layout:

```text
header | ROOT_KEY_DERIVATION | KEY_ENVELOPE | PAYLOAD | METADATA | attachments* | MANIFEST
```

Attachments are `CONTENT_EVIDENCE` (encrypted) and `EVIDENCE` sections, each
with its own ID. The `MANIFEST` is encrypted, always last and required. It lists
every attachment's ID, kind and SHA-256.

A package token covers the header, the `PAYLOAD` section header, the SHA-256 of
the payload body, and everything from `METADATA` up to the token. The two key
sections are left out, so that a later password change would not invalidate it.

The file hash and the payload hash are computed once, at creation, and stored in
the metadata. With the password they are taken as given, so `info` and
`timestamp` do not read the payload.

The format is still changing under version 1: records made by `v0.1.0` cannot be
read by the current code, and the other way round.

A password proves possession of a secret, not identity or authorship.

## Known limitations

- Replacing a record with an older copy of itself is not detected.
- Anyone with the password can change the attachments and the manifest.
- Without the password the manifest cannot be checked: removing the latest
  round of timestamps goes unnoticed.
- A token means nothing until its signature has been verified.
- `info` does not notice a damaged payload; `extract` does, and so does
  recomputing a package hash without the password.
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
