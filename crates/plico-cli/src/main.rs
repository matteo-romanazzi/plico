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
  plico stamp <file> --tsa <url> [-o <output>]
  plico verify <sealed> [--extract <output>]

stamp sends the SHA-256 of the file to a timestamp authority, packs the file and
the reply as an ASiC-S container and encrypts it with age (passphrase). The
default output is <file>.asics.age. `age -d` decrypts it; the result is a zip
whose META-INF/timestamp.tst `openssl ts -verify` can check.

verify decrypts, checks that the token covers the file and prints the time the
authority claims. With --extract it also writes the file.

The authority's signature is NOT verified. Do not rely on this as proof yet.

The password is prompted for. When standard input is not a terminal, the first
line of standard input is used instead.";

/// Largest reply accepted from a timestamp authority.
const MAX_TSA_REPLY: u64 = 128 * 1024;

type CliResult = Result<(), Box<dyn Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let result = match args.as_slice() {
        ["stamp", file, "--tsa", url] => stamp(file.as_ref(), url, None),
        ["stamp", file, "--tsa", url, "-o", output] => {
            stamp(file.as_ref(), url, Some(output.as_ref()))
        }
        ["verify", sealed] => verify(sealed.as_ref(), None),
        ["verify", sealed, "--extract", output] => verify(sealed.as_ref(), Some(output.as_ref())),
        ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => {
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

fn stamp(file: &Path, url: &str, output: Option<&Path>) -> CliResult {
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("the file has no UTF-8 name")?;
    let output = match output {
        Some(path) => path.to_path_buf(),
        None => file.with_file_name(format!("{name}.asics.age")),
    };
    refuse_existing(&output)?;

    let data =
        Zeroizing::new(fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?);
    let password = read_password(true)?;

    let request = TimestampRequest::new(plico_core::sha256(&data))?;
    let token = request_token(&request, url)?;
    let sealed = plico_core::seal(name, &data, &token, &password)?;

    let mut temporary = temporary_beside(&output)?;
    io::Write::write_all(temporary.as_file_mut(), &sealed)?;
    persist_new(temporary, &output)?;

    println!("wrote {}", output.display());
    println!("stamped at (authority's claim)  {}", token.gen_time()?);
    println!("the authority's signature has NOT been verified");
    Ok(())
}

fn verify(sealed: &Path, extract: Option<&Path>) -> CliResult {
    if let Some(path) = extract {
        refuse_existing(path)?;
    }
    let bytes = fs::read(sealed).map_err(|e| format!("cannot read {}: {e}", sealed.display()))?;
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
    println!("the token covers the file; the authority's signature is NOT verified");

    if let Some(path) = extract {
        let mut temporary = temporary_beside(path)?;
        io::Write::write_all(temporary.as_file_mut(), &opened.data)?;
        persist_new(temporary, path)?;
        println!("extracted {}", path.display());
    }
    Ok(())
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
