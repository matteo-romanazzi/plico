//! Command-line frontend for `plico-core`.

use std::error::Error;
use std::fs;
use std::io::{self, BufReader, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use plico_core::{InputFile, StampConfig, Trust, Upgrade};
use zeroize::Zeroizing;

const USAGE: &str = "\
Usage:
  plico stamp <file>... --tsa <name|url> [-o <output>] [--ca <roots.pem>] [--no-ocsp]
  plico write --tsa <name|url> [-o <output>] [--ca <roots.pem>] [--no-ocsp]
  plico check <bundle> [--ca <roots.pem>]
  plico verify <bundle> [--extract <folder>] [--ca <roots.pem>]
  plico upgrade <bundle> [--ca <roots.pem>]
  plico providers
  plico --version

stamp packs the files with a random timestamp salt, sends the SHA-256 of that
package to a timestamp authority and writes a zip holding
container.asics.age, the package and the token as an ASiC-S container encrypted
with age (passphrase), and timestamp.tst, a plaintext copy of the token. One
token covers all the files. With one file the zip is <file>.plico by default;
with several, name it with -o. Thanks to the salt, neither the authority nor
someone holding the zip can confirm a guess about the files.

write opens your editor ($VISUAL, $EDITOR, else notepad or vi) on an empty
temporary text file. When you close it, the text is stamped and saved as a
bundle like stamp makes, at the path you give with -o or are asked for. The
temporary file is deleted afterwards, but it was plaintext on disk meanwhile.

check is the quick look at the postmark: it checks the authority's signature on
the plaintext token, and the stored revocation answers, without the password and
without reading the encrypted part. It does not show that the file inside is the
one that was stamped; verify does.

verify decrypts, checks that the token covers the files and equals the plaintext
copy, and checks the authority's signature and certificate chain. With
--extract it also writes the files into that folder.

Right after stamping, the issuer of each certificate in the authority's chain,
below the root, is asked whether that certificate is still good (OCSP). The
signed answers are stored in the bundle as ocsp-0.der, ocsp-1.der and so on, in
the clear; they say nothing about your file. verify checks them offline. A
responder may hand back a cached answer issued shortly before your stamp; that
is normal. upgrade (no password needed) can later add one issued after it; how
soon there is one is up to the responder. --no-ocsp skips the step.

The token's signature is checked against your operating system's trusted roots
and the certificates that come with Plico for the listed providers, or only
against the certificates in --ca (PEM or DER) when you give it. The
chain is judged at the token's own time. A trusted root does not make an
authority a qualified one.

providers lists timestamp authorities that need no account, for you to choose
from. Give --tsa the name of one, or the URL of any other.

The password is prompted for. When standard input is not a terminal, the first
line of standard input is used instead.";

type CliResult = Result<(), Box<dyn Error>>;

#[derive(Default)]
struct Options {
    /// The files to stamp, or the one bundle to work on.
    inputs: Vec<PathBuf>,
    tsa: Option<String>,
    output: Option<PathBuf>,
    extract: Option<PathBuf>,
    ca: Option<PathBuf>,
    no_ocsp: bool,
}

enum Command {
    Stamp(Options),
    Write(Options),
    Check(Options),
    Verify(Options),
    Upgrade(Options),
    Providers,
    Help,
    Version,
}

fn parse(args: &[&str]) -> Result<Command, String> {
    let (&name, rest) = args.split_first().ok_or("")?;
    if matches!(name, "help" | "--help" | "-h") {
        return Ok(Command::Help);
    }
    if matches!(name, "--version" | "-V") {
        return Ok(Command::Version);
    }
    if name == "providers" {
        return match rest {
            [] => Ok(Command::Providers),
            _ => Err("providers takes no arguments".into()),
        };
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
            input => options.inputs.push(input.into()),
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
        if input == options.inputs.is_empty() {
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
    if name != "stamp" && options.inputs.len() > 1 {
        return Err("too many arguments".into());
    }
    match name {
        "stamp" => wants(true, true, false).map(|()| Command::Stamp(options)),
        "write" => wants(true, false, false).map(|()| Command::Write(options)),
        "check" => wants(false, true, false).map(|()| Command::Check(options)),
        "verify" => wants(false, true, true).map(|()| Command::Verify(options)),
        "upgrade" => wants(false, true, false).map(|()| Command::Upgrade(options)),
        other => Err(format!("unknown command {other}")),
    }
}

/// The roots to trust: the given file, or else the operating system's.
fn trust(ca: Option<&Path>) -> Result<Trust, String> {
    Ok(match ca {
        Some(path) => Trust::Roots(read(path)?),
        None => Trust::System,
    })
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// The option that can help with an error, in this client's terms.
fn hint(error: &(dyn Error + 'static)) -> &'static str {
    match error.downcast_ref::<plico_core::Error>() {
        Some(plico_core::Error::Refused(_)) => " (see --ca)",
        Some(plico_core::Error::Trust(_)) => " (give --ca <roots.pem>)",
        _ => "",
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let result = match parse(&args) {
        Ok(Command::Stamp(options)) => stamp(&options),
        Ok(Command::Write(options)) => write(&options),
        Ok(Command::Check(options)) => check(&options),
        Ok(Command::Verify(options)) => verify(&options),
        Ok(Command::Upgrade(options)) => upgrade(&options),
        Ok(Command::Providers) => {
            providers();
            Ok(())
        }
        Ok(Command::Version) => {
            println!("plico {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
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
            eprintln!("error: {error}{}", hint(error.as_ref()));
            ExitCode::FAILURE
        }
    }
}

fn providers() {
    for provider in plico_core::PROVIDERS {
        println!("{provider}");
    }
    println!(
        "Tried on {}; authorities change. Being listed is not an endorsement.",
        plico_core::PROVIDERS_CHECKED
    );
    println!("Stamp with: plico stamp <file> --tsa <name>");
}

fn stamp(options: &Options) -> CliResult {
    let names = options
        .inputs
        .iter()
        .map(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| format!("{} has no UTF-8 name", path.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let output = match (&options.output, options.inputs.as_slice(), names.as_slice()) {
        (Some(path), ..) => path.clone(),
        (None, [file], [name]) => file.with_file_name(plico_core::default_bundle_name(name)),
        _ => return Err("name the bundle with -o when stamping several files".into()),
    };
    plico_core::ensure_absent(&output)?;

    let mut readers = options
        .inputs
        .iter()
        .map(|path| {
            fs::File::open(path)
                .map(BufReader::new)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut files: Vec<_> = names
        .iter()
        .zip(readers.iter_mut())
        .map(|(name, data)| InputFile { name, data })
        .collect();
    let config = stamp_config(options)?;
    let password = read_password(true)?;
    let stamped = plico_core::write_new(&output, |out| {
        plico_core::stamp(&mut files, &password, &config, out)
    })?;
    saved(&output, &stamped)
}

/// The bundle a command works on.
fn bundle_path(options: &Options) -> Result<&Path, &'static str> {
    options
        .inputs
        .first()
        .map(PathBuf::as_path)
        .ok_or("a bundle is required")
}

fn stamp_config(options: &Options) -> Result<StampConfig, Box<dyn Error>> {
    Ok(StampConfig {
        tsa_url: options.tsa.clone().ok_or("--tsa is required")?,
        trust: trust(options.ca.as_deref())?,
        ocsp: !options.no_ocsp,
        sealed_name: None,
    })
}

fn saved(output: &Path, stamped: &plico_core::Stamped) -> CliResult {
    println!("wrote {}", output.display());
    print!("{stamped}");
    Ok(())
}

/// Opens the editor on a temporary file, then stamps what was written.
fn write(options: &Options) -> CliResult {
    let output = match &options.output {
        Some(path) => path.clone(),
        None => ask_output()?,
    };
    plico_core::ensure_absent(&output)?;
    let name = output
        .file_name()
        .and_then(|name| name.to_str())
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

    plico_core::check_note(&data)?;
    let config = stamp_config(options)?;
    let password = read_password(true)?;
    let stamped = plico_core::write_new(&output, |out| {
        plico_core::stamp_note(name, &data, &password, &config, out)
    })?;
    saved(&output, &stamped)
}

/// Notepad by its full path: by name alone, one planted beside this program
/// would be started instead.
fn default_editor() -> String {
    if cfg!(windows) {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        format!(r"{windows}\System32\notepad.exe")
    } else {
        "vi".to_owned()
    }
}

fn run_editor(path: &Path) -> CliResult {
    let command = std::env::var("VISUAL").or_else(|_| std::env::var("EDITOR"));
    let mut words = match &command {
        Ok(command) => command.split_whitespace().map(str::to_owned).collect(),
        Err(_) => vec![default_editor()],
    }
    .into_iter();
    let program = words.next().ok_or("the editor command is empty")?;
    let status = std::process::Command::new(&program)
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

fn check(options: &Options) -> CliResult {
    let path = bundle_path(options)?;
    let trust = trust(options.ca.as_deref())?;
    let file = open(path)?;
    let postmark = plico_core::check(io::BufReader::new(file), &trust)?;
    print!("{postmark}");
    match postmark.problem() {
        Some(problem) => Err(problem.into()),
        None => Ok(()),
    }
}

fn verify(options: &Options) -> CliResult {
    let path = bundle_path(options)?;
    let trust = trust(options.ca.as_deref())?;
    let bundle = io::BufReader::new(open(path)?);
    let password = read_password(false)?;
    let checked = match &options.extract {
        Some(folder) => {
            let (checked, paths) = plico_core::extract(bundle, &password, &trust, folder)?;
            print!("{checked}");
            for path in paths {
                println!("extracted {}", path.display());
            }
            checked
        }
        None => {
            let checked = plico_core::verify(bundle, &password, &trust)?;
            print!("{checked}");
            checked
        }
    };
    // The files are still written above, but the exit status says whether the
    // authority could be trusted.
    match checked.problem() {
        Some(problem) => Err(problem.into()),
        None => Ok(()),
    }
}

fn open(path: &Path) -> Result<fs::File, String> {
    fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn upgrade(options: &Options) -> CliResult {
    let path = bundle_path(options)?;
    let trust = trust(options.ca.as_deref())?;
    let outcome = plico_core::upgrade(io::BufReader::new(open(path)?), &trust)?;
    if let Upgrade::Updated { answers, .. } = &outcome {
        // The old bundle is opened inside, so that it is closed before it is
        // replaced.
        plico_core::replace_with(path, |out| {
            let old = open(path).map_err(plico_core::Error::Io)?;
            plico_core::write_upgraded(io::BufReader::new(old), answers, out)
        })?;
        println!("updated {}", path.display());
    }
    print!("{outcome}");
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

    let mut password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
    // Asked again rather than failing, which would lose a note just written.
    while confirm && password.is_empty() {
        eprintln!("The password cannot be empty.");
        password = Zeroizing::new(rpassword::prompt_password("Password: ")?);
    }
    if confirm && *rpassword::prompt_password("Repeat password: ")? != *password {
        return Err("passwords do not match".into());
    }
    Ok(password)
}
