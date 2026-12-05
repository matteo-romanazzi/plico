//! Command-line frontend for `plico-core`.

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use plico_core::{CreateInput, TimestampRequest, TimestampToken};
use tempfile::NamedTempFile;

const USAGE: &str = "\
Usage:
  plico create <input> <record> --user <name> [--media-type <type>]
  plico info <record>
  plico extract <record> <output>
  plico timestamp <record> --tsa <url> [--package]
  plico evidence <record> <directory> [--content]

timestamp stamps the SHA-256 of the file inside the record, and sends that hash
to the authority. With --package it stamps the encrypted record instead, which
needs no password. evidence exports package tokens, or with --content the tokens
over the file.

Timestamping is a work in progress: signatures are not verified.

Passwords are prompted for. When standard input is not a terminal, the first
line of standard input is used instead.";

/// Largest reply accepted from a timestamp authority.
const MAX_TSA_REPLY: u64 = 128 * 1024;

type CliResult = Result<(), Box<dyn Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let result = match args.as_slice() {
        ["create", input, record, options @ ..] => create(input.as_ref(), record.as_ref(), options),
        ["info", record] => info(record.as_ref()),
        ["extract", record, output] => extract(record.as_ref(), output.as_ref()),
        ["timestamp", record, "--tsa", url] => timestamp_content(record.as_ref(), url),
        ["timestamp", record, "--tsa", url, "--package"] => timestamp_package(record.as_ref(), url),
        ["evidence", record, directory] => evidence(record.as_ref(), directory.as_ref()),
        ["evidence", record, directory, "--content"] => {
            content_evidence(record.as_ref(), directory.as_ref())
        }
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

fn create(input: &Path, record: &Path, options: &[&str]) -> CliResult {
    let mut user = None;
    let mut media_type = "application/octet-stream";

    let mut options = options.iter();
    while let Some(option) = options.next() {
        let value = options
            .next()
            .ok_or_else(|| format!("missing value for {option}"))?;
        match *option {
            "--user" => user = Some(*value),
            "--media-type" => media_type = value,
            other => return Err(format!("unknown option {other}").into()),
        }
    }

    let details = CreateInput {
        user: user.ok_or("--user is required")?.to_owned(),
        filename: input
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("input has no UTF-8 file name")?
            .to_owned(),
        media_type: media_type.to_owned(),
    };

    refuse_existing(record)?;
    let mut source = BufReader::new(open_file(input)?);
    let password = read_password(true)?;

    let mut temporary = temporary_beside(record)?;
    {
        let mut destination = BufWriter::new(temporary.as_file_mut());
        plico_core::create(&mut source, &mut destination, password.as_bytes(), &details)?;
        destination.flush()?;
    }
    persist_new(temporary, record)?;

    println!("created {}", record.display());
    Ok(())
}

fn info(record: &Path) -> CliResult {
    let file = BufReader::new(open_file(record)?);
    let password = read_password(false)?;
    let opened = plico_core::open(file, password.as_bytes())?;
    let metadata = opened.metadata();
    let payload = &metadata.file_metadata;

    // Strings come from the record, so print them escaped.
    println!("user              {:?}", metadata.user);
    println!("filename          {:?}", payload.filename);
    println!("media type        {:?}", payload.media_type);
    println!("size              {} bytes", payload.file_size);
    println!("sha256            {}", hex(&payload.file_hash));
    println!("record id         {:032x}", metadata.record_id);
    println!("file instance id  {:032x}", payload.file_instance_id);
    println!(
        "created           {} ms since the Unix epoch (local clock)",
        metadata.operation_time
    );
    println!(
        "content tokens    {} (signatures not verified)",
        opened.content_timestamp_count()
    );
    println!(
        "package tokens    {} (signatures not verified)",
        opened.evidence_count()
    );
    Ok(())
}

fn extract(record: &Path, output: &Path) -> CliResult {
    refuse_existing(output)?;
    let file = BufReader::new(open_file(record)?);
    let password = read_password(false)?;
    let mut opened = plico_core::open(file, password.as_bytes())?;

    // The temporary file is deleted unless extraction fully succeeds.
    let mut temporary = temporary_beside(output)?;
    {
        let mut destination = BufWriter::new(temporary.as_file_mut());
        opened.extract(&mut destination)?;
        destination.flush()?;
    }
    persist_new(temporary, output)?;

    println!("extracted {}", output.display());
    Ok(())
}

fn timestamp_content(record: &Path, url: &str) -> CliResult {
    let file = BufReader::new(open_file(record)?);
    let password = read_password(false)?;
    let mut opened = plico_core::open(file, password.as_bytes())?;

    // Never stamp a hash that the stored content does not match.
    opened.extract(&mut io::sink())?;
    let request = TimestampRequest::new(opened.metadata().file_metadata.file_hash)?;
    let token = request_token(&request, url)?;

    let mut temporary = copy_beside(record)?;
    opened.append_content_timestamp(temporary.as_file_mut(), &token)?;
    // Windows cannot replace a file that is still open.
    drop(opened);
    replace(temporary, record)?;

    report_added("content", record);
    Ok(())
}

fn timestamp_package(record: &Path, url: &str) -> CliResult {
    let current = plico_core::evidence(&mut BufReader::new(open_file(record)?))?;
    let request = TimestampRequest::new(current.commitment)?;
    let token = request_token(&request, url)?;

    let mut temporary = copy_beside(record)?;
    plico_core::append_timestamp(temporary.as_file_mut(), &token)?;
    replace(temporary, record)?;

    report_added("package", record);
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

/// A temporary copy of a record, to append to before replacing the original.
fn copy_beside(record: &Path) -> Result<NamedTempFile, Box<dyn Error>> {
    let mut temporary = temporary_beside(record)?;
    io::copy(&mut open_file(record)?, temporary.as_file_mut())?;
    Ok(temporary)
}

/// Replaces a record with its updated copy in one step.
fn replace(temporary: NamedTempFile, record: &Path) -> CliResult {
    temporary
        .as_file()
        .set_permissions(fs::metadata(record)?.permissions())?;
    temporary.as_file().sync_all()?;
    temporary.persist(record)?;
    Ok(())
}

fn report_added(kind: &str, record: &Path) {
    println!("{kind} timestamp added to {}", record.display());
    println!("the authority's signature has NOT been verified; see the README");
}

fn evidence(record: &Path, directory: &Path) -> CliResult {
    let found = plico_core::evidence(&mut BufReader::new(open_file(record)?))?;

    println!("commitment (sha256)  {}", hex(&found.commitment));
    write_tokens(directory, "token", &found.tokens)
}

fn content_evidence(record: &Path, directory: &Path) -> CliResult {
    let file = BufReader::new(open_file(record)?);
    let password = read_password(false)?;
    let opened = plico_core::open(file, password.as_bytes())?;
    let tokens = opened.content_timestamps()?;

    println!(
        "file (sha256)  {}",
        hex(&opened.metadata().file_metadata.file_hash)
    );
    write_tokens(directory, "content-token", &tokens)
}

fn write_tokens(directory: &Path, prefix: &str, tokens: &[Vec<u8>]) -> CliResult {
    fs::create_dir_all(directory)?;
    for (index, token) in tokens.iter().enumerate() {
        let path = directory.join(format!("{prefix}-{}.der", index + 1));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut file| file.write_all(token))
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        println!("wrote {}", path.display());
    }
    if tokens.is_empty() {
        println!("no timestamp tokens");
    }
    Ok(())
}

fn open_file(path: &Path) -> Result<File, String> {
    File::open(path).map_err(|error| format!("cannot open {}: {error}", path.display()))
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

fn read_password(confirm: bool) -> Result<String, Box<dyn Error>> {
    if !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_owned());
    }

    let password = rpassword::prompt_password("Password: ")?;
    if confirm && rpassword::prompt_password("Repeat password: ")? != password {
        return Err("passwords do not match".into());
    }
    Ok(password)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
