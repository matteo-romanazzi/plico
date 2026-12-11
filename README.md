# Plico

> **Work in progress.** The command line may change without notice, the code
> has not been audited, and revocation evidence has gaps (see below). Do not
> rely on it for anything that matters yet.

*Plico* is Italian for a sealed packet of documents. Like a letter, yours is
sealed, with the postmark on the outside: the contents need your password, while
anyone can see the timestamp.

**Prove what you had, and when, without showing it to anyone.** Useful for
ideas, research, contracts and archives. Built on open standards, so your files
work with standard tools.

```bash
plico stamp idea.txt --tsa <url>    # seal it, with a trusted date
plico check idea.txt.plico          # quick: check the postmark, no password
plico verify idea.txt.plico         # open it and check everything
```

## Why Plico

Trusted timestamping is not made for regular users. The standards give you the
parts, but you still have to salt the file, talk to the authority, check its
reply, collect revocation evidence for its certificates, and package and encrypt
the result. Plico does that in one command, and checks it in another.

It is also built to protect your privacy: everything happens on your machine, and
the authority only ever sees a salted fingerprint. You could ask an AI agent to
run the steps for you, but it may need to read your file to do it. An agent that
runs Plico does not have to.

### Why not a new file format?

With coding agents, inventing a file format is almost free. Making it last isn't:
it needs independent tools, scrutiny and people who can still read it years from
now. Existing standards already have those, so Plico spends its effort on making
them easy to use. A `.plico` file is a plain zip of standard parts, and a proof
does not depend on Plico still being around.

## How it works

**Prove what you had, and when.** Plico packs your file with a random
*timestamp salt*, computes a fingerprint (SHA-256) of the two and asks a
timestamp authority to sign it together with the current time
([RFC 3161](https://www.rfc-editor.org/rfc/rfc3161)). Change one byte of the
file and the proof no longer matches. Plico checks the authority's signature and
certificate chain, and stores revocation evidence when the authority offers it.

**Without showing it to anyone.** Only the fingerprint is sent. Your file never
leaves your machine, and the copy Plico saves is encrypted with your password.
Because of the salt, nobody can test a guess about your file against the
fingerprint, even for a one-line idea.

**With standard tools.** You don't need Plico to check or open what it made:

| Part | Open standard | Works with |
|---|---|---|
| Proof of date | RFC 3161 | `openssl ts -verify` |
| Encryption | [age](https://age-encryption.org/v1) | `age -d` |
| File, salt and proof together | ASiC-S (ETSI EN 319 162) | `unzip` |

The [exact commands](#checking-the-result-without-plico) are below.

## Where it's going

- **Archiving:** keeping files, with proof of when they existed, for the long
  term.
- **Every platform:** all features live in one Rust library (`plico-core`), so a
  command line, a GUI or a mobile app can behave the same. Today there is the
  command line (`plico-cli`).
- **Quick checks** that don't depend on file size. `check` does this for the
  postmark; showing that the sealed file matches it still takes `verify`.

## Usage

```bash
cargo build --release
plico stamp note.txt --tsa <url of an RFC 3161 authority>   # writes note.txt.plico
plico check note.txt.plico                                  # postmark only: no password, any file size
plico verify note.txt.plico                                 # decrypts, checks the token covers the file
plico verify note.txt.plico --extract recovered/            # writes recovered/note.txt
```

Several files can share one timestamp, which then covers them all together:

```bash
plico stamp contract.pdf photo.jpg --tsa <url> -o case.plico
```

Changing, adding or removing any of them breaks the proof. Folders are not
supported, and to prove the date of one file you have to hand over the whole
package.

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
| `stamp`, `write` | the timestamp authority given with `--tsa`, then the OCSP responders named in its certificate chain (skipped with `--no-ocsp`) |
| `upgrade` | the OCSP responders |
| `check`, `verify` | nothing |

> **Privacy:** the authority receives the SHA-256 of your file packed with a
> random timestamp salt, so it cannot recognise the file or confirm a guess. The
> OCSP responders are asked about the authority's certificates, not your file. All
> of them see your IP address and the time of the request.

## Checking the result without Plico

`note.txt.plico` is a plain zip:

```text
container.asics.age   package.zip and the token, as an ASiC-S zip encrypted with age
ocsp-0.der, ...       signed "certificate is good" answers, one per certificate, in the clear
timestamp.tst         the RFC 3161 token, in the clear
```

The token comes last because it is only known once the files have been written,
which lets Plico handle files of any size without loading them. A zip's index
at the end lets `check` read the small entries without touching the large one.

To check the proof with standard tools, open the sealed part, then verify the
token against `package.zip`:

```bash
unzip note.txt.plico -d bundle
age -d bundle/container.asics.age > note.asics   # passphrase mode
unzip note.asics -d note                         # package.zip and the token
openssl ts -verify -data note/package.zip -in note/META-INF/timestamp.tst -token_in -CAfile <ca.pem>
unzip note/package.zip -d package                # data/<your files> and timestamp-salt.txt
```

To prove your date to someone, give them `package.zip` and the token. The token
covers the file and the salt together, so it cannot be checked against
`note.txt` alone.

If the authority's certificate chain needs intermediates, add
`-untrusted <chain.pem>`.

## What is inside

| Layer | Standard |
|---|---|
| Bundle | plain zip: `timestamp.tst`, `ocsp-N.der` (optional), `container.asics.age` |
| Revocation | OCSP responses (RFC 6960) for the certificates below the root |
| Encryption | age, passphrase recipient (scrypt, ChaCha20-Poly1305) |
| Container | ASiC-S zip: `mimetype`, `package.zip`, `META-INF/timestamp.tst` |
| Package | zip: `data/<each file>`, `timestamp-salt.txt` (32 random bytes, in hex) |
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
out. `verify` still writes the files with `--extract`, but exits with an error.

## Revocation evidence (OCSP)

A certificate can be cancelled before it expires, and so can any certificate
above it. Right after stamping, Plico walks the chain from the time-stamping
certificate up to, but not including, the root. It asks each one's issuer whether
it is still good, and stores the signed answers as `ocsp-0.der`, `ocsp-1.der` and
so on. They contain nothing about your file. `verify` checks them **offline**:
the issuer's signature, which certificate each is about, and that the status is
"good". So it keeps working after the certificates expire. If any certificate is
revoked, `stamp` writes nothing.

**The catch: caching.** An answer proves the certificate was good at the time
the answer was produced. Responders such as DigiCert's serve answers produced up
to a day earlier, so right after a stamp the stored answer usually **predates**
the stamp. It is genuine, but it does not prove the certificate was not
revoked at the stamp. `stamp` and `verify` say so and by how much. Run

```bash
plico upgrade note.txt.plico
```

later (no password needed). It asks again, keeps any newer answer, and says
when one covers the stamp. `--no-ocsp` skips the step.

Plico runs when you run it; it is not a service that watches certificates.
How often answers are refreshed is up to each responder. Some refresh daily;
for certificate authorities it can be far less often.

Answers signed by the issuer or by a responder certificate it issued are
accepted. Not covered: revocation lists (CRLs), the ESS `signingCertificateV2` binding, and whether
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

- Revocation: OCSP only, no CRLs. A cached answer may predate the stamp until
  `plico upgrade`. Certificates without an OCSP address, or whose responder does
  not know them, leave no revocation evidence.
  Nothing is re-timestamped, so the stored answers' own signatures will age.
- Up to 256 files per bundle, and no folders. Files are streamed, so their size
  is not limited by memory: a 4.5 GiB file was stamped and checked with about
  260 MiB of memory, nearly all of it age's password hashing.
- Batching, renewal and a second time source from the design brief are not
  implemented.
- Wiping secrets from memory is best effort: the password is zeroized after
  use, but copies made by dependencies are not tracked. File contents pass
  through small buffers that are not wiped.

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
