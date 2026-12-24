# Plico in detail

The reference material behind the [README](../README.md).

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

## Why not a new file format?

With coding agents, inventing a file format is almost free. Making it last isn't:
it needs independent tools, scrutiny and people who can still read it years from
now. Existing standards already have those, so Plico spends its effort on making
them easy to use. A `.plico` file is a plain zip of standard parts, and a proof
does not depend on Plico still being around.

## Why Rust

Plico is built with interoperability in mind: open standards let other tools
read what it makes, and Rust lets other languages reuse how it makes it.

- **A systems language:** it compiles to native code with no runtime to install,
  and controls memory closely enough to stream files of any size.
- **Memory safe:** the compiler rules out whole classes of bugs, which matters for
  a program that reads files from other people. Plico's own code has no `unsafe`
  blocks; some of its dependencies do.
- **Usable from other languages:** the core is a library, and Rust can expose it
  through a foreign function interface (FFI), so that apps written in other
  languages can share one implementation. Plico has no FFI bindings yet.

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
name.enc              the plico's name, encrypted, only if the name is hidden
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
| Bundle | plain zip, in this order: `container.asics.age`, `name.enc` (optional), `ocsp-0.der` to `ocsp-N.der` (optional, at most 8), `timestamp.tst` |
| Revocation | OCSP responses (RFC 6960) for the certificates below the root |
| Encryption | age, passphrase recipient (scrypt, ChaCha20-Poly1305) |
| Container | ASiC-S zip: `mimetype`, `package.zip`, `META-INF/timestamp.tst` |
| Package | zip: `data/<each file>`, `timestamp-salt.txt` (32 random bytes, in hex) |
| Timestamp | RFC 3161 token, stored byte for byte as received |

A plico can be saved under a random file name, with its real name inside as
`name.enc`: a version byte (1), a 10-byte salt, a 12-byte nonce, then the name,
padded with zero bytes to a multiple of 32 and encrypted with
ChaCha20-Poly1305. The key is scrypt (N = 2^18, r = 8, p = 1) of the password,
with `plico hidden name v1` and the salt as scrypt's salt. Plicos in one folder
with the same password share a salt, so that they unlock together. The stamp
does not cover the name, and a proof does not carry it.

## Signature checking

`stamp` and `verify` check the authority's signature and certificate chain:

- the signature verifies with the signer certificate's key, and the signed
  attributes match the token's contents;
- the signer certificate is marked for time stamping only (RFC 3161);
- the chain leads to a trusted root and was valid **at the time the token
  states**, not today, so tokens stay checkable after the authority's
  certificate expires.

Roots come from your operating system's trust store (on Windows also the
machine-wide and auto-updated stores) and the two certificates Plico ships (see
[Authorities tried](#authorities-tried)), or only from the certificates in
`--ca <file>` (PEM or DER) if you give it, which is how a private authority is
trusted. `stamp` writes nothing if the reply does not check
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

**Cached answers.** An answer shows the certificate was good at the time it was
issued. Responders cache their answers (DigiCert's have been more than a day
old), so right after a stamp the stored one is usually from a little before it.
That is normal. `stamp` and `verify` show by how much. For an answer issued after
the stamp, run

```bash
plico upgrade note.txt.plico
```

later (no password needed). It asks again, keeps any newer answer, and says
when one covers the stamp. `--no-ocsp` skips the step.

Plico runs when you run it; it is not a service that watches certificates.
How often answers are refreshed is up to each responder. Some refresh daily;
for certificate authorities it can be far less often.

Answers signed by the issuer or by a responder certificate it issued are
accepted. Not covered: revocation lists (CRLs), the ESS `signingCertificateV2` binding, and
whether the authority is a **qualified** one under eIDAS. A trusted root does not make a
stamp legally qualified. The time is the one the authority states.

## Authorities tried

`plico providers` prints the ones that worked without an account or a fee. They
were tried on 2026-12-17 with a random file (only a SHA-256 was sent). This is
what happened, not an endorsement, and authorities change.

| Authority | Revocation answers stored |
|---|---|
| APED `timestamp.aped.gov.gr/qtss` | signer; the intermediate names no responder |
| Cartão de Cidadão `ts.cartaodecidadao.pt/tsa/server` | signer |
| Certum `time.certum.pl` | intermediate; the responder answers "unknown" for the signer |
| DigiCert `timestamp.digicert.com` | whole chain |
| GlobalSign `timestamp.globalsign.com/tsa/r6advanced1` | whole chain |
| Microsoft `timestamp.acs.microsoft.com` | none: no responder named |
| Sectigo `timestamp.sectigo.com` | whole chain |
| SSL.com `ts.ssl.com` | none: no responder named |

Refused, as tried on 2026-12-06: Apple `timestamp.apple.com/ts01` signs with
SHA-1, and FreeTSA `freetsa.org/tsr` uses ECDSA with SHA-512, which the crypto
backend does not support.

Windows does not trust APED's or Cartão de Cidadão's certificates, so Plico
ships them and trusts them beside the system's roots: the APED Global Root CA,
and Portugal's "EC de Assinatura Digital Qualificada do Cartão de Cidadão
0018". The latter is an issuing CA, not a root, so its own revocation is not
checked, and a signer under another issuer is not covered. `--ca` replaces all
of these with the certificates you give.

## Known limitations

- Revocation: OCSP only, no CRLs. A cached answer may be from before the stamp
  until `plico upgrade`. Certificates without an OCSP address, or whose responder does
  not know them, leave no revocation evidence.
  Nothing is re-timestamped, so the stored answers' own signatures will age.
- Up to 256 files per bundle, and no folders. Files are streamed, so their size
  is not limited by memory: a 4.5 GiB file was stamped and checked with about
  260 MiB of memory, nearly all of it age's password hashing.
- Not implemented: batching, renewal (re-timestamping before algorithms age) and
  a second, independent time source.
- Wiping secrets from memory is best effort: the password is zeroized after
  use, but copies made by dependencies are not tracked. File contents pass
  through small buffers that are not wiped.

## Where it's going

- **Archiving:** keeping files, with proof of when they existed, for the long
  term.
- **Every platform:** all features live in one Rust library (`plico-core`), so a
  command line, a GUI or a mobile app can behave the same. Today there are the
  command line (`plico-cli`) and a desktop window (`plico-desktop`, work in
  progress).
- **Quick checks** that don't depend on file size. `check` does this for the
  postmark; showing that the sealed file matches it still takes `verify`.
