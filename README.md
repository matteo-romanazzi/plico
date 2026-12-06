# Plico

> **Work in progress.** The command line may change without notice, the code
> has not been audited, and timestamp signatures are not verified. Do not rely
> on it for anything that matters yet.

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
plico stamp note.txt --tsa <url of an RFC 3161 authority>   # writes note.txt.asics.age
plico verify note.txt.asics.age                             # decrypts, checks the token covers the file
plico verify note.txt.asics.age --extract note.recovered.txt
```

You are prompted for the password. When standard input is not a terminal, the
first line of standard input is used instead. Existing files are never
overwritten.

> **Privacy:** the authority receives the plain SHA-256 of your file, the
> requester's IP address and the time. An authority that has the file, or can
> guess it, can recognise it.

## Checking the result without Plico

```bash
age -d note.txt.asics.age > note.asics        # passphrase mode
unzip note.asics -d note
openssl ts -verify -data note/note.txt -in note/META-INF/timestamp.tst -token_in -CAfile <ca.pem>
```

If the authority's certificate chain needs intermediates, add
`-untrusted <chain.pem>`.

## What is inside

| Layer | Standard |
|---|---|
| Encryption | age, passphrase recipient (scrypt, ChaCha20-Poly1305) |
| Container | ASiC-S zip: `mimetype`, the file, `META-INF/timestamp.tst` |
| Timestamp | RFC 3161 token, stored byte for byte as received |

`stamp` checks the authority's reply status, hash and nonce. **It does not
verify the authority's signature or certificates**: use OpenSSL as shown above.

## Known limitations

- Signatures and certificate chains are not verified by Plico.
- No validation material (certificates, revocation data) is stored beyond what
  the token itself carries, so long-term validation may need extra data.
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
