//! Command-line frontend for `plico-core`.

use std::error::Error;
use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use plico_core::{TimestampRequest, TimestampToken};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

const USAGE: &str = "\
Usage:
  plico stamp <file> --tsa <url> [-o <output>] [--ca <roots.pem>] [--no-ocsp]
  plico write --tsa <url> [-o <output>] [--ca <roots.pem>] [--no-ocsp]
  plico verify <bundle> [--extract <output>] [--ca <roots.pem>]
  plico upgrade <bundle> [--ca <roots.pem>]

stamp sends the SHA-256 of the file to a timestamp authority and writes a zip
(<file>.plico by default) holding two things: container.asics.age, the file and
the token as an ASiC-S container encrypted with age (passphrase), and
timestamp.tst, a plaintext copy of the token. The copy can be checked without
the password with `openssl ts -verify`, but it also shows the file's SHA-256 to
anyone holding the zip.

write opens your editor ($VISUAL, $EDITOR, else notepad or vi) on an empty
temporary text file. When you close it, the text is stamped and saved as a
bundle like stamp makes, at the path you give with -o or are asked for. The
temporary file is deleted afterwards, but it was plaintext on disk meanwhile.

verify decrypts, checks that the token covers the file and equals the plaintext
copy, and checks the authority's signature and certificate chain. With
--extract it also writes the file.

Right after stamping, the authority's certificate issuer is asked whether that
certificate is still good (OCSP). The signed answer is stored in the bundle as
ocsp.der, in the clear; it says nothing about your file. verify checks it
offline. A responder may hand back a cached answer produced BEFORE your stamp,
which is genuine but does not prove the certificate was good at that moment.
upgrade (no password needed) asks again and replaces the answer once a newer one
exists. --no-ocsp skips the step.

The token's signature is checked against your operating system's trusted roots,
or only against the certificates in --ca (PEM or DER) when you give it. The
chain is judged at the token's own time. Only the signer certificate's
revocation is covered, not the intermediates above it, and a trusted root does
not make an authority a qualified one.

The password is prompted for. When standard input is not a terminal, the first
line of standard input is used instead.";

/// Largest reply accepted from a timestamp authority.
const MAX_TSA_REPLY: u64 = 128 * 1024;
/// Largest reply accepted from an OCSP responder.
const MAX_OCSP_REPLY: u64 = 256 * 1024;

type CliResult = Result<(), Box<dyn Error>>;

/// An OCSP answer as received, with what checking it established.
type Fetched = (Vec<u8>, plico_core::Revocation);

#[derive(Default)]
struct Options {
    /// The file to stamp, or the bundle to verify.
    input: Option<PathBuf>,
    tsa: Option<String>,
    output: Option<PathBuf>,
    extract: Option<PathBuf>,
    ca: Option<PathBuf>,
    no_ocsp: bool,
}

enum Command {
    Stamp(Options),
    Write(Options),
    Verify(Options),
    Upgrade(Options),
    Help,
}

fn parse(args: &[&str]) -> Result<Command, String> {
    let (&name, rest) = args.split_first().ok_or("")?;
    if matches!(name, "help" | "--help" | "-h") {
        return Ok(Command::Help);
    }

    let mut options = Options::default();
    let mut rest = rest.iter();
    while let Some(&word) = rest.next() {
        let mut value = |flag: &str| {
            rest.next()
                .copied()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match word {
            "--tsa" => options.tsa = Some(value(word)?.to_owned()),
            "-o" => options.output = Some(value(word)?.into()),
            "--extract" => options.extract = Some(value(word)?.into()),
            "--ca" => options.ca = Some(value(word)?.into()),
            "--no-ocsp" => options.no_ocsp = true,
            flag if flag.starts_with('-') => return Err(format!("unknown option {flag}")),
            input if options.input.is_none() => options.input = Some(input.into()),
            _ => return Err("too many arguments".into()),
        }
    }

    let wants = |tsa: bool, input: bool, extract: bool| -> Result<(), String> {
        if tsa != options.tsa.is_some() {
            return Err(if tsa {
                "--tsa is required"
            } else {
                "--tsa does not apply here"
            }
            .into());
        }
        if input != options.input.is_some() {
            return Err(if input {
                "a file argument is required"
            } else {
                "unexpected file argument"
            }
            .into());
        }
        if !extract && options.extract.is_some() {
            return Err("--extract does not apply here".into());
        }
        if extract && options.output.is_some() {
            return Err("-o does not apply here".into());
        }
        Ok(())
    };
    match name {
        "stamp" => wants(true, true, false).map(|()| Command::Stamp(options)),
        "write" => wants(true, false, false).map(|()| Command::Write(options)),
        "verify" => wants(false, true, true).map(|()| Command::Verify(options)),
        "upgrade" => wants(false, true, false).map(|()| Command::Upgrade(options)),
        other => Err(format!("unknown command {other}")),
    }
}

/// The roots to trust: the given file, or else the operating system's.
fn load_roots(ca: Option<&Path>) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};

    let Some(path) = ca else {
        let loaded = rustls_native_certs::load_native_certs();
        let mut roots: Vec<Vec<u8>> = loaded.certs.iter().map(|c| c.as_ref().to_vec()).collect();
        roots.extend(more_windows_roots());
        roots.sort();
        roots.dedup();
        if roots.is_empty() {
            return Err("no operating system roots found; give --ca <roots.pem>".into());
        }
        return Ok(roots);
    };

    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    // A DER certificate starts with a SEQUENCE; anything else is read as PEM.
    let roots: Vec<Vec<u8>> = if bytes.first() == Some(&0x30) {
        vec![bytes]
    } else {
        CertificateDer::pem_slice_iter(&bytes)
            .map(|cert| cert.map(|c| c.as_ref().to_vec()))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("cannot read certificates from {}: {e}", path.display()))?
    };
    if roots.is_empty() {
        return Err(format!("no certificates in {}", path.display()).into());
    }
    Ok(roots)
}

/// The usual loader misses roots that Windows keeps in the machine-wide store
/// and in its auto-updated third-party store (Microsoft's own time-stamping
/// root is one).
#[cfg(windows)]
fn more_windows_roots() -> Vec<Vec<u8>> {
    use schannel::cert_store::CertStore;

    [
        CertStore::open_local_machine("ROOT"),
        CertStore::open_local_machine("AuthRoot"),
        CertStore::open_current_user("AuthRoot"),
    ]
    .into_iter()
    .flatten()
    .flat_map(|store| {
        store
            .certs()
            .map(|cert| cert.to_der().to_vec())
            .collect::<Vec<_>>()
    })
    .collect()
}

#[cfg(not(windows))]
fn more_windows_roots() -> Vec<Vec<u8>> {
    Vec::new()
}

fn report(verified: &plico_core::Verified) {
    // The subject comes from a certificate, so print it escaped.
    println!("signature  verified, signer {:?}", verified.signer);
    println!("           chain trusted at the token's time");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let result = match parse(&args) {
        Ok(Command::Stamp(options)) => stamp(&options),
        Ok(Command::Write(options)) => write(&options),
        Ok(Command::Verify(options)) => verify(&options),
        Ok(Command::Upgrade(options)) => upgrade(&options),
        Ok(Command::Help) => {
            println!("{USAGE}");
            Ok(())
        }
        Err(reason) => {
            if !reason.is_empty() {
                eprintln!("error: {reason}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn stamp(options: &Options) -> CliResult {
    let file = options.input.as_deref().ok_or("a file is required")?;
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("the file has no UTF-8 name")?;
    let output = match &options.output {
        Some(path) => path.clone(),
        None => file.with_file_name(format!("{name}.plico")),
    };
    refuse_existing(&output)?;

    let data =
        Zeroizing::new(fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?);
    stamp_bytes(name, &data, options, &output)
}

fn stamp_bytes(name: &str, data: &[u8], options: &Options, output: &Path) -> CliResult {
    let url = options.tsa.as_deref().ok_or("--tsa is required")?;
    let roots = load_roots(options.ca.as_deref())?;
    let password = read_password(true)?;

    let request = TimestampRequest::new(plico_core::sha256(data))?;
    let token = request_token(&request, url)?;
    // Nothing is written for a token that does not check out.
    let verified = plico_core::verify(token.der(), &roots)
        .map_err(|e| format!("the authority's reply was refused: {e} (see --ca)"))?;
    // A revoked certificate stops the stamp. Any other trouble with revocation
    // is reported and the stamp goes ahead: it stays valid, and `upgrade` can
    // add the answer later.
    let mut revocation_note = None;
    let revocation = if options.no_ocsp {
        None
    } else {
        match fetch_revocation(&verified) {
            Ok(fetched) => fetched,
            Err(error)
                if error
                    .downcast_ref::<plico_core::Error>()
                    .is_some_and(|e| matches!(e, plico_core::Error::Revoked)) =>
            {
                return Err(error);
            }
            Err(error) => {
                revocation_note = Some(error.to_string());
                None
            }
        }
    };
    let ocsp = revocation.as_ref().map(|(bytes, _)| bytes.as_slice());
    let sealed = plico_core::seal(name, data, &token, ocsp, &password)?;

    let mut temporary = temporary_beside(output)?;
    io::Write::write_all(temporary.as_file_mut(), &sealed)?;
    persist_new(temporary, output)?;

    println!("wrote {}", output.display());
    println!("time       {} (authority's claim)", token.gen_time()?);
    report(&verified);
    match &revocation {
        Some((_, revocation)) => report_revocation(revocation, true),
        None if options.no_ocsp => println!("revocation  skipped (--no-ocsp)"),
        None if revocation_note.is_some() => println!(
            "revocation  NOT stored: {}
            the stamp is still valid; try `plico upgrade` later",
            revocation_note.as_deref().unwrap_or_default()
        ),
        None => println!("revocation  none stored: the certificate names no responder"),
    }
    Ok(())
}

/// Opens the editor on a temporary file, then stamps what was written.
fn write(options: &Options) -> CliResult {
    let output = match &options.output {
        Some(path) => path.clone(),
        None => ask_output()?,
    };
    refuse_existing(&output)?;
    let name = output
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .map(|stem| {
            if stem.contains('.') {
                stem.to_owned()
            } else {
                format!("{stem}.txt")
            }
        })
        .ok_or("the output has no UTF-8 name")?;

    let temporary = tempfile::Builder::new()
        .prefix("plico-")
        .suffix(".txt")
        .tempfile()?
        // Close our handle: Windows editors cannot open a file held open here.
        .into_temp_path();
    run_editor(&temporary)?;
    let data = Zeroizing::new(fs::read(&temporary)?);
    // Best effort: the file is plaintext, so blank it before it is deleted.
    let _ = fs::write(&temporary, vec![0u8; data.len()]);
    drop(temporary);

    if data.iter().all(u8::is_ascii_whitespace) {
        return Err("nothing was written, so nothing was stamped".into());
    }
    stamp_bytes(&name, &data, options, &output)
}

fn run_editor(path: &Path) -> CliResult {
    let command = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_else(|_| if cfg!(windows) { "notepad" } else { "vi" }.to_owned());
    let mut words = command.split_whitespace();
    let program = words.next().ok_or("the editor command is empty")?;
    let status = std::process::Command::new(program)
        .args(words)
        .arg(path)
        .status()
        .map_err(|e| format!("cannot start the editor {program:?}: {e}"))?;
    if !status.success() {
        return Err(format!("the editor exited with {status}").into());
    }
    Ok(())
}

fn ask_output() -> Result<PathBuf, Box<dyn Error>> {
    if !io::stdin().is_terminal() {
        return Err("give the output path with -o when input is not a terminal".into());
    }
    eprint!("Save the bundle as (e.g. note.txt.plico): ");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let path = line.trim();
    if path.is_empty() {
        return Err("no output path given".into());
    }
    Ok(PathBuf::from(path))
}

fn verify(options: &Options) -> CliResult {
    let bundle = options.input.as_deref().ok_or("a bundle is required")?;
    if let Some(path) = &options.extract {
        refuse_existing(path)?;
    }
    let roots = load_roots(options.ca.as_deref())?;
    let bytes = fs::read(bundle).map_err(|e| format!("cannot read {}: {e}", bundle.display()))?;
    let password = read_password(false)?;
    let opened = plico_core::open(&bytes, &password)?;

    // The name comes from the file, so print it escaped.
    println!("file name  {:?}", opened.name);
    println!("size       {} bytes", opened.data.len());
    println!("sha256     {}", hex(opened.token.hash()));
    println!(
        "time       {} (authority's claim)",
        opened.token.gen_time()?
    );
    println!("the token covers the file and matches the plaintext copy");
    let verified = plico_core::verify(opened.token.der(), &roots);
    let mut revocation_ok = true;
    match &verified {
        Ok(verified) => {
            report(verified);
            match &opened.ocsp {
                None => println!(
                    "revocation  none stored; `plico upgrade` can add it while the responder still answers"
                ),
                Some(answer) => match verified.check_revocation(answer) {
                    Ok(revocation) => report_revocation(&revocation, false),
                    Err(error) => {
                        revocation_ok = false;
                        println!("revocation  NOT verified: {error}");
                    }
                },
            }
        }
        Err(error) => println!("signature  NOT verified: {error}"),
    }

    if let Some(path) = &options.extract {
        let mut temporary = temporary_beside(path)?;
        io::Write::write_all(temporary.as_file_mut(), &opened.data)?;
        persist_new(temporary, path)?;
        println!("extracted {}", path.display());
    }
    // The file is still handed over above, but the exit status says whether the
    // authority could be trusted.
    verified.map_err(Box::<dyn Error>::from)?;
    if !revocation_ok {
        return Err("the stored revocation answer did not check out".into());
    }
    Ok(())
}

/// Asks the issuer's responder about the signer certificate again and keeps
/// the newer answer. Works on the clear part of the bundle: no password.
fn upgrade(options: &Options) -> CliResult {
    let path = options.input.as_deref().ok_or("a bundle is required")?;
    let roots = load_roots(options.ca.as_deref())?;
    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let evidence = plico_core::bundled_evidence(&bytes)?;
    let verified = plico_core::verify(&evidence.token, &roots)?;
    report(&verified);

    let Some((answer, fresh)) = fetch_revocation(&verified)? else {
        return Err("the signer certificate names no OCSP responder".into());
    };
    if let Some(old) = &evidence.ocsp {
        let old = verified.check_revocation(old)?;
        if fresh.this_update <= old.this_update {
            println!("revocation  the responder has nothing newer than what is stored");
            report_revocation(&old, false);
            return Ok(());
        }
    }

    let upgraded = plico_core::replace_ocsp(&bytes, &answer)?;
    let mut temporary = temporary_beside(path)?;
    io::Write::write_all(temporary.as_file_mut(), &upgraded)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(path)
        .map_err(|e| format!("cannot replace {}: {}", path.display(), e.error))?;
    println!("updated {}", path.display());
    report_revocation(&fresh, true);
    Ok(())
}

/// Asks the responder and checks its answer. `None` when the certificate names
/// no responder.
fn fetch_revocation(verified: &plico_core::Verified) -> Result<Option<Fetched>, Box<dyn Error>> {
    let Some(query) = verified.ocsp_query()? else {
        return Ok(None);
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let answer = agent
        .post(&query.url)
        .header("Content-Type", "application/ocsp-request")
        .send(&query.body[..])
        .and_then(|mut reply| {
            reply
                .body_mut()
                .with_config()
                .limit(MAX_OCSP_REPLY)
                .read_to_vec()
        })
        .map_err(|e| {
            format!(
                "cannot get revocation data from {}: {e} (--no-ocsp skips it)",
                query.url
            )
        })?;
    let revocation = verified.check_revocation(&answer)?;
    Ok(Some((answer, revocation)))
}

fn report_revocation(revocation: &plico_core::Revocation, fresh: bool) {
    println!(
        "revocation  certificate was good as of {} (answer produced {}{})",
        revocation.this_update,
        revocation.produced_at,
        if fresh { ", just fetched" } else { "" },
    );
    if revocation.covers_stamp {
        println!(
            "            produced {} after the stamp, so it covers the stamp",
            span(revocation.seconds_after_stamp)
        );
    } else {
        println!(
            "            but that is {} BEFORE the stamp (the responder serves cached answers),",
            span(-revocation.seconds_after_stamp)
        );
        println!(
            "            so it does not yet prove anything about the stamp: run `plico upgrade` later"
        );
    }
}

fn span(seconds: i64) -> String {
    let (hours, minutes) = (seconds / 3600, seconds % 3600 / 60);
    if hours > 0 {
        format!("{hours} h {minutes} min")
    } else {
        format!("{minutes} min")
    }
}

fn request_token(request: &TimestampRequest, url: &str) -> Result<TimestampToken, Box<dyn Error>> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    let reply = agent
        .post(url)
        .header("Content-Type", "application/timestamp-query")
        .send(&request.to_der()?[..])?
        .body_mut()
        .with_config()
        .limit(MAX_TSA_REPLY)
        .read_to_vec()?;
    Ok(request.accept(&reply)?)
}

fn refuse_existing(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("{} already exists", path.display()));
    }
    Ok(())
}

fn temporary_beside(target: &Path) -> io::Result<NamedTempFile> {
    let directory = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    NamedTempFile::new_in(directory)
}

fn persist_new(temporary: NamedTempFile, target: &Path) -> CliResult {
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(target)
        .map_err(|error| format!("cannot write {}: {}", target.display(), error.error))?;
    Ok(())
}

fn read_password(confirm: bool) -> Result<Zeroizing<String>, Box<dyn Error>> {
    if !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        return Ok(Zeroizing::new(
            line.trim_end_matches(['\r', '\n']).to_owned(),
        ));
    }

    let password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
    if confirm && *rpassword::prompt_password("Repeat password: ")? != *password {
        return Err("passwords do not match".into());
    }
    Ok(password)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
