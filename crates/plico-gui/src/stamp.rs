//! Stamping a new plico into a folder of a vault.

use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use plico_core::{InputFile, StampConfig};
use serde::{Deserialize, Serialize};
use tauri::State;
use zeroize::Zeroizing;

use crate::access::Access;
use crate::{WRITING, allowed_roots, background, trust_of};

/// The passwords of plicos being made and of unlocked folders, until the page
/// says to forget them. They stay on this side: the page only holds a number
/// for each.
#[derive(Default)]
pub struct Passwords(Mutex<(u32, HashMap<u32, Zeroizing<String>>)>);

impl Passwords {
    fn kept(&self) -> MutexGuard<'_, (u32, HashMap<u32, Zeroizing<String>>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, password: Zeroizing<String>) -> u32 {
        let mut kept = self.kept();
        kept.0 += 1;
        let number = kept.0;
        kept.1.insert(number, password);
        number
    }

    pub fn get(&self, number: u32) -> Option<Zeroizing<String>> {
        self.kept().1.get(&number).cloned()
    }

    fn forget(&self, number: u32) {
        self.kept().1.remove(&number);
    }
}

#[tauri::command]
pub fn keep_password(passwords: State<'_, Passwords>, password: String) -> u32 {
    passwords.keep(Zeroizing::new(password))
}

#[tauri::command]
pub fn forget_password(passwords: State<'_, Passwords>, number: u32) {
    passwords.forget(number);
}

/// What goes into a plico: a file on disk, or a note's PDF, held in memory.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Item {
    File { path: PathBuf },
    Note { name: String, pdf: String },
}

type Source = (String, Box<dyn Read + Send>);

fn source(item: Item) -> Result<Source, String> {
    match item {
        Item::File { path } => {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or("a file has no usable name")?
                .to_owned();
            let file = fs::File::open(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            Ok((name, Box::new(file)))
        }
        Item::Note { name, pdf } => {
            let bytes = STANDARD.decode(pdf).map_err(|e| e.to_string())?;
            Ok((name, Box::new(Cursor::new(bytes))))
        }
    }
}

/// Where the plico called `name` goes. The name must not lead out of `folder`.
fn target(folder: &Path, name: &str) -> Result<PathBuf, String> {
    if Path::new(name).file_name() != Some(name.as_ref()) || name.contains([':', '/', '\\']) {
        return Err("Give the plico a name without / \\ or :".into());
    }
    let target = folder.join(name);
    if target.exists() {
        return Err("There is already a plico with that name here.".into());
    }
    Ok(target)
}

/// The sealed names of the hidden plicos directly in `folder`, each with its
/// file name.
pub fn sealed_names(folder: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let entries = fs::read_dir(folder).map_err(|e| format!("cannot read the folder: {e}"))?;
    Ok(entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let file = entry.file_name().into_string().ok()?;
            Some((file, sealed_name(&entry.path())?))
        })
        .collect())
}

/// Most plicos a password is tried on, as each try takes a second or so.
const MAX_TRIES: usize = 10;

/// Whether the password opens one of the plicos directly in `folder`, the
/// newest first. Nothing in them is decrypted.
#[tauri::command]
pub async fn opens_any(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    folder: PathBuf,
    number: u32,
) -> Result<bool, String> {
    let password = passwords.get(number).ok_or("Type the password again.")?;
    access.listable(&folder)?;
    background(move || {
        let listed = crate::contents(&folder)?;
        Ok(listed.bundles().take(MAX_TRIES).any(|name| {
            fs::File::open(folder.join(name)).is_ok_and(|file| {
                plico_core::check_password(BufReader::new(file), &password).is_ok()
            })
        }))
    })
    .await
}

/// The sealed name of the plico at `path`, if it is one with a hidden name.
pub fn sealed_name(path: &Path) -> Option<Vec<u8>> {
    let plico = path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("plico"));
    if !plico || !path.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    plico_core::sealed_name(BufReader::new(file)).ok().flatten()
}

/// The file to write for the plico called `name`: that name, or a random one,
/// with the name sealed to go inside.
fn output(
    folder: &Path,
    name: &str,
    hidden: bool,
    password: &str,
) -> Result<(PathBuf, Option<Vec<u8>>), String> {
    // The name is checked even if it is to be hidden.
    let plain = target(folder, name)?;
    if !hidden {
        return Ok((plain, None));
    }
    let neighbours: Vec<Vec<u8>> = sealed_names(folder)?
        .into_iter()
        .map(|(_, sealed)| sealed)
        .collect();
    let real = name.strip_suffix(".plico").unwrap_or(name);
    let sealed = plico_core::seal_name(password, real, &neighbours).map_err(|e| e.to_string())?;
    let random = plico_core::random_file_name().map_err(|e| e.to_string())?;
    Ok((target(folder, &random)?, Some(sealed)))
}

#[derive(Serialize)]
pub struct Saved {
    /// The time the authority claims.
    time: String,
    /// The name of the file written.
    file: String,
}

/// The real names of the hidden plicos in `folder` that the password reads, as
/// pairs of file name and name.
#[tauri::command]
pub async fn reveal_names(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    folder: PathBuf,
    number: u32,
) -> Result<Vec<(String, String)>, String> {
    let password = passwords.get(number).ok_or("Type the password again.")?;
    access.listable(&folder)?;
    background(move || {
        let (files, sealed): (Vec<_>, Vec<_>) = sealed_names(&folder)?.into_iter().unzip();
        let names = plico_core::reveal_names(&password, &sealed).map_err(|e| e.to_string())?;
        Ok(files
            .into_iter()
            .zip(names)
            .filter_map(|(file, name)| Some((file, format!("{}.plico", name?))))
            .collect())
    })
    .await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn stamp_plico(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    folder: PathBuf,
    name: String,
    hidden: bool,
    items: Vec<Item>,
    number: u32,
    tsa: String,
    roots: Option<PathBuf>,
    ocsp: bool,
) -> Result<Saved, String> {
    let password = passwords.get(number).ok_or("This plico has no password.")?;
    access.listable(&folder)?;
    allowed_roots(&access, roots.as_deref())?;
    for item in &items {
        if let Item::File { path } = item {
            access.readable(path)?;
        }
    }
    WRITING.fetch_add(1, Ordering::SeqCst);
    let result = background(move || {
        // Before the authority is asked: a stamp may cost money.
        let (output, sealed_name) = output(&folder, &name, hidden, &password)?;
        let config = StampConfig {
            tsa_url: tsa,
            trust: trust_of(roots.as_deref())?,
            ocsp,
            sealed_name,
        };
        let mut sources = items
            .into_iter()
            .map(source)
            .collect::<Result<Vec<_>, _>>()?;
        let mut files: Vec<InputFile> = sources
            .iter_mut()
            .map(|(name, data)| InputFile {
                name: name.as_str(),
                data: data.as_mut(),
            })
            .collect();
        plico_core::write_new(&output, |out| {
            plico_core::stamp(&mut files, &password, &config, out)
        })
        .map(|stamped| Saved {
            time: stamped.time,
            file: output
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
        })
        .map_err(|e| e.to_string())
    })
    .await;
    WRITING.fetch_sub(1, Ordering::SeqCst);
    if result.is_ok() {
        passwords.forget(number);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_is_kept_until_forgotten() {
        let passwords = Passwords::default();
        let first = passwords.keep(Zeroizing::new("one".into()));
        let second = passwords.keep(Zeroizing::new("two".into()));
        assert_eq!(passwords.get(first).unwrap().as_str(), "one");
        passwords.forget(first);
        assert!(passwords.get(first).is_none());
        assert_eq!(passwords.get(second).unwrap().as_str(), "two");
    }

    #[test]
    fn a_name_stays_in_its_folder_and_overwrites_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path();
        assert_eq!(target(folder, "a.plico").unwrap(), folder.join("a.plico"));
        for name in [
            "",
            "..",
            "../a.plico",
            "a/b.plico",
            "a\\b.plico",
            "C:a.plico",
        ] {
            assert!(target(folder, name).is_err(), "{name}");
        }
        fs::write(folder.join("a.plico"), b"x").unwrap();
        assert!(target(folder, "a.plico").is_err());
    }
}
