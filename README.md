<p align="center"><img src="docs/logo.svg" alt="" width="128"></p>

# Plico

> **plico** (*Italian, noun*)
>
> A set of papers, letters or documents, folded or not, gathered and enclosed in
> an envelope or wrapper, usually sealed.

**Prove what you had, and when, without showing it to anyone.**

A song you just finished. The state of a flat on the day you got the keys. A
research idea, a design, a signed contract. Plico seals your files with your
password and gets an independent authority to postmark them with the date.

- **Yours alone.** Your files never leave your computer.
- **Dated by someone else.** You're not asking anyone to take your word for when.
- **Tamper-evident.** Change a single byte and the proof no longer matches.
- **Built to outlast us.** Open standards mean you can open and check your proof
  even without Plico.
- **Free.** Open source, and it works with timestamp services that need no account
  or fee.

## Quickstart

These steps use the terminal. Download `plico-cli` from the
[releases page](https://github.com/matteo-romanazzi/plico/releases) (Windows
`.zip` or Linux `.tar.gz`) and extract it. On other systems, install
[Rust](https://rustup.rs) and run `cargo build --release -p plico-cli`.

The commands below say `plico`. From inside the extracted folder, type
`.\plico.exe` on Windows or `./plico` on Linux.

**Seal and date a file.** You choose a password, and get `idea.txt.plico`:

```bash
plico stamp idea.txt --tsa digicert
```

`digicert` is the authority that signs the date. `plico providers` lists others
that need no account.

**Open it and check everything.** Add `--extract out/` to get your files back:

```bash
plico verify idea.txt.plico
```

**Check only the date**, without the password. This does not check the files
inside:

```bash
plico check idea.txt.plico
```

**A day or so later**, add newer proof that the authority's certificate had not
been cancelled when you stamped:

```bash
plico upgrade idea.txt.plico
```

You can also seal several files under one date, or type a note:

```bash
plico stamp contract.pdf photo.jpg --tsa digicert -o case.plico
plico write --tsa digicert -o note.txt.plico
```

Plico never overwrites an existing file.

## Desktop window (work in progress)

A window for people who would rather not type commands. It is unfinished, and
has its own download, `plico-desktop`.

- **Works:** make a plico from notes and files, stamp it, open it, extract its
  files, share a proof and check one, and make, rename and delete folders and
  plicos (deleting is permanent). It can also hide a plico's file name, so
  that only its password shows it.
- **Portable:** everything it remembers is kept in a `plico-data` folder beside
  the program, so it can live on a USB stick. Take that folder along when you
  move or update it.
- **Not yet:** a plico is only saved once you stamp it, so closing the window
  before that loses it. Newer certificate answers can only be fetched with
  `plico upgrade`.

To build it yourself, install [Rust](https://rustup.rs) and [Node.js](https://nodejs.org),
then run this inside the repository (it has been built on Windows):

```bash
cd crates/plico-gui
npm ci
npm run build
cargo run
```

## Good to know

**Can I get a qualified timestamp?** Yes. That depends on the authority you
choose: if it issues qualified timestamps, yours is qualified, and its date is
presumed correct in the EU. Give `--tsa` the authority's name or web address; for
now it must be one that asks for no login. Plico does not check qualified status
itself, so look the authority up on the
[EU Trusted List](https://webgate.ec.europa.eu/tl-browser/).

**And if it isn't qualified?** It still counts: in the EU a timestamp can't be
rejected as evidence for that reason alone
([eIDAS](https://eur-lex.europa.eu/eli/reg/2014/910/oj), Article 41).

**Is it finished?** Not yet. Plico is under active development and hasn't had an
independent security audit, and its file format may still change.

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
