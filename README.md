# Plico

> **Work in progress.** The command line may change without notice, the code
> has not been audited, and revocation is not checked. Do not rely on it for
> anything that matters yet.

Plico timestamps a file without uploading it. Only the file's SHA-256 goes to
an RFC 3161 timestamp authority. The file and the authority's token are packed
as a standard ASiC-S container (ETSI EN 319 162) and encrypted with a password
in the standard age format. No part of the output is a Plico-specific format,
so it can be checked with off-the-shelf tools.

This repository holds the Rust library (`plico-core`, which does no network or
file I/O) and the `plico` command-line tool (`plico-cli`).

## Usage

```bash
cargo build --release
plico stamp note.txt --tsa <url of an RFC 3161 authority>   # writes note.txt.plico
plico verify note.txt.plico                                 # decrypts, checks the token covers the file
plico verify note.txt.plico --extract note.recovered.txt
```

To write a note and stamp it in one go, use `write`. It opens your editor
(`$VISUAL`, `$EDITOR`, else Notepad or `vi`) on a temporary file, and when you
close the editor it stamps the text and saves the bundle:

```bash
plico write --tsa <url> -o idea.txt.plico
```

The temporary file is plaintext while you edit. It is blanked and deleted
afterwards, on a best-effort basis.

You are prompted for the password. When standard input is not a terminal, the
first line of standard input is used instead. Existing files are never
overwritten.

> **Privacy:** the authority receives the plain SHA-256 of your file, the
> requester's IP address and the time. An authority that has the file, or can
> guess it, can recognise it.

## Checking the result without Plico

`note.txt.plico` is a plain zip with two entries:

```text
timestamp.tst         the RFC 3161 token, in the clear
container.asics.age   the file and the token, as an ASiC-S zip encrypted with age
```

The token alone can be checked without the password, against the original file:

```bash
unzip note.txt.plico -d bundle
openssl ts -verify -data note.txt -in bundle/timestamp.tst -token_in -CAfile <ca.pem>
```

> **The plaintext token shows your file's SHA-256 to anyone who holds the
> bundle**, so they can confirm a guess about the file's content without the
> password. The encrypted copy protects the content, not its hash.

To open the sealed part with standard tools:

```bash
age -d bundle/container.asics.age > note.asics   # passphrase mode
unzip note.asics -d note
```

If the authority's certificate chain needs intermediates, add
`-untrusted <chain.pem>`.

## What is inside

| Layer | Standard |
|---|---|
| Bundle | plain zip: `timestamp.tst`, `container.asics.age` |
| Encryption | age, passphrase recipient (scrypt, ChaCha20-Poly1305) |
| Container | ASiC-S zip: `mimetype`, the file, `META-INF/timestamp.tst` |
| Timestamp | RFC 3161 token, stored byte for byte as received |

## Signature checking

`stamp` and `verify` check the authority's signature and certificate chain:

- the signature verifies with the signer certificate's key, and the signed
  attributes match the token's contents;
- the signer certificate is marked for time stamping only (RFC 3161);
- the chain leads to a trusted root and was valid **at the time the token
  states**, not today, so tokens stay checkable after the authority's
  certificate expires.

Roots come from your operating system's trust store, or only from the
certificates in `--ca <file>` (PEM or DER) if you give it, which is how a
private authority is trusted. `stamp` writes nothing if the reply does not check
out. `verify` still extracts with `--extract`, but exits with an error.

Not checked: **revocation** (whether the authority's certificate was cancelled),
the ESS `signingCertificateV2` binding, and whether the authority is a
**qualified** one under eIDAS. A trusted root does not make a stamp legally
qualified. The time is the authority's claim.

## Known limitations

- Revocation is not checked, and no validation material is stored with the token.
- One file per container, held in memory (1 GiB limit when opening).
- The salted commitment, batching, renewal and a second time source from the
  design brief are not implemented.
- Wiping secrets from memory is best effort: the password and plaintext are
  zeroized after use, but copies made by dependencies are not tracked.

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

The test fixtures in `crates/plico-core/src/fixtures/` were produced with a
throwaway OpenSSL authority.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).

## AI assistance

Developed with help from Claude, Anthropic's AI model. See
[`CLAUDE.md`](CLAUDE.md).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
