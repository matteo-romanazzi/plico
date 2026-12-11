# Plico

> **Work in progress.** The command line may change without notice, the code
> has not been audited, and revocation evidence is only partial (see below). Do
> not rely on it for anything that matters yet.

Plico timestamps a file without uploading it. Only the file's SHA-256 goes to
an RFC 3161 timestamp authority. The file and the authority's token are packed
as a standard ASiC-S container (ETSI EN 319 162) and encrypted with a password
in the standard age format. No part of the output is a Plico-specific format,
so it can be checked with off-the-shelf tools.

This repository holds the Rust library (`plico-core`) and the `plico`
command-line tool (`plico-cli`). Every feature is in the library, including the
network calls and saving files, so any client (command line, GUI, mobile app) is
a thin adapter that collects input and shows results.

## Goals

- **Archiving.** The long-term aim is to keep files with proof of when they
  existed.
- **Standard formats only.** What Plico writes can be opened and checked without
  Plico.
- **Your file stays with you.** Only its hash goes to the timestamp authority.
- **Runs anywhere.** All features live in one library, so a command line, a GUI
  or a mobile app behave the same. Today only the command line exists.
- **Quick to check.** Details about a record are kept apart from its content, so
  that checking it need not depend on the file's size. This is not fully there
  yet: `verify` still decrypts the whole file.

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

## Network access

| Command | Contacts |
|---|---|
| `stamp`, `write` | the timestamp authority given with `--tsa`, then the OCSP responder named in its certificate (skipped with `--no-ocsp`) |
| `upgrade` | the OCSP responder |
| `verify` | nothing |

> **Privacy:** the authority receives the plain SHA-256 of your file. An
> authority that has the file, or can guess it, can recognise it. The OCSP
> responder is asked about the authority's certificate, not your file. Both see
> your IP address and the time of the request.

## Checking the result without Plico

`note.txt.plico` is a plain zip with two entries:

```text
timestamp.tst         the RFC 3161 token, in the clear
ocsp.der              the issuer's signed "certificate is good" answer, in the clear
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
| Bundle | plain zip: `timestamp.tst`, `ocsp.der` (optional), `container.asics.age` |
| Revocation | OCSP response (RFC 6960) for the signer certificate |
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

Roots come from your operating system's trust store (on Windows also the machine-wide and auto-updated stores), or only from the
certificates in `--ca <file>` (PEM or DER) if you give it, which is how a
private authority is trusted. `stamp` writes nothing if the reply does not check
out. `verify` still extracts with `--extract`, but exits with an error.

## Revocation evidence (OCSP)

A certificate can be cancelled before it expires. Right after stamping, Plico
asks the certificate's issuer whether the time-stamping certificate is still
good, and stores the signed answer as `ocsp.der`. It contains nothing about your
file. `verify` checks it **offline**: the issuer's signature, that it is about
this certificate, and that the status is "good". So it keeps working after the
certificates expire.

**The catch: caching.** An answer proves the certificate was good at the time
the answer was produced. Responders such as DigiCert's serve answers produced up
to a day earlier, so right after a stamp the stored answer usually **predates**
the stamp. It is genuine, but it does not prove the certificate was not
revoked at the stamp. `stamp` and `verify` say so and by how much. Run

```bash
plico upgrade note.txt.plico
```

later (no password needed). It asks again and keeps the newer answer, and says
when one finally covers the stamp. `--no-ocsp` skips the step.

Covered: the **signer certificate** only. Answers signed by the issuer or by a
responder certificate it issued are accepted. Not covered: the intermediates
above it, the ESS `signingCertificateV2` binding, and whether
the authority is a **qualified** one under eIDAS. A trusted root does not make a
stamp legally qualified. The time is the authority's claim.

## Authorities tried

Tried on 2026-12-06 with a throwaway file (only its SHA-256 was sent). This is
what happened, not an endorsement, and authorities change.

| Authority | Signature | Revocation answer |
|---|---|---|
| DigiCert `timestamp.digicert.com` | verified (RSA) | stored; cached, predates the stamp |
| Sectigo `timestamp.sectigo.com` (also served at Entrust's address) | verified | stored; cached, predates the stamp |
| GlobalSign `timestamp.globalsign.com/tsa/r6advanced1` | verified | stored, delegated responder; predates the stamp |
| SSL.com `ts.ssl.com` | verified (ECDSA) | none: the certificate names no responder |
| Microsoft `timestamp.acs.microsoft.com` | verified | none: the certificate names no responder |
| Certum `time.certum.pl` | verified | not stored: Certum's responder answers "unknown" for its own certificate (OpenSSL gets the same) |
| Apple `timestamp.apple.com/ts01` | **refused**: signs with SHA-1 | n/a |
| FreeTSA `freetsa.org/tsr` | **refused**: ECDSA with SHA-512 is not supported by our crypto backend | n/a |

None of these is a qualified authority. Apple and FreeTSA are refused with a
specific message, not a generic failure.

## Known limitations

- Revocation: only the signer certificate. A cached answer may predate the
  stamp until `plico upgrade`. Authorities without an OCSP address, or whose
  responder does not know them, leave no revocation evidence.
  Nothing is re-timestamped, so the stored answer's own signature will age.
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
