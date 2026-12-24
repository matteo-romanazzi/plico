//! Stamping a new plico into a folder of a vault.

use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use plico_core::{InputFile, StampConfig};
use serde::Deserialize;
use tauri::State;
use zeroize::Zeroizing;

use crate::access::Access;
use crate::{WRITING, allowed_roots, background, trust_of};

/// The passwords of the plicos being made, until they are stamped. They stay on
/// this side: the page only holds a number for each.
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

/// Returns the time the authority claims.
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn stamp_plico(
    access: State<'_, Access>,
    passwords: State<'_, Passwords>,
    folder: PathBuf,
    name: String,
    items: Vec<Item>,
    number: u32,
    tsa: String,
    roots: Option<PathBuf>,
    ocsp: bool,
) -> Result<String, String> {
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
        let output = target(&folder, &name)?;
        let config = StampConfig {
            tsa_url: tsa,
            trust: trust_of(roots.as_deref())?,
            ocsp,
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
        .map(|stamped| stamped.time)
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
