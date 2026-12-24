//! What is remembered from one run to the next, in `settings.json`: the folders
//! and a few preferences. No password or hidden name is ever in it.
//!
//! It is portable: everything is kept in a `plico-data` folder beside the
//! program, unless nothing can be written there, as in Program Files. Folders
//! on the same removable or second drive are remembered relative to the
//! program, so that they are found under another drive letter.

use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::access::Access;

/// The data folder beside the program.
const PORTABLE: &str = "plico-data";

const FILE: &str = "settings.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    /// The address of the timestamp authority used last.
    authority: String,
    /// Minutes without a click or key before unlocked folders lock.
    lock_minutes: u32,
    /// Whether a new plico starts with its name hidden.
    hide_names: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            authority: String::new(),
            lock_minutes: 5,
            hide_names: false,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    folders: Vec<PathBuf>,
    #[serde(flatten)]
    preferences: Preferences,
}

#[derive(Default)]
pub struct Settings(Mutex<Kept>);

#[derive(Default)]
struct Kept {
    stored: Stored,
    /// Where it is saved, unless that would overwrite what could not be read.
    file: Option<PathBuf>,
    /// The program's folder, when it is portable.
    base: Option<PathBuf>,
    /// Whether the file was unreadable and has been set aside.
    damaged: bool,
}

/// The program's folder and its data folder, which is made if need be. None if
/// nothing can be written there.
pub fn portable() -> Option<(PathBuf, PathBuf)> {
    let program = std::env::current_exe().ok()?;
    let base = program.parent()?;
    let data = base.join(PORTABLE);
    fs::create_dir_all(&data).ok()?;
    let probe = data.join(".probe");
    fs::write(&probe, []).ok()?;
    let _ = fs::remove_file(probe);
    Some((base.to_owned(), data))
}

/// `folder` as it is saved by a program in `base`: relative, so that it moves
/// with the program, if it is inside `base` or on the same Windows drive. Not
/// on the system drive, where the program may be moved and the folders stay.
fn relative(folder: &Path, base: &Path, system: Option<&OsStr>) -> PathBuf {
    let parts: Vec<_> = folder.components().collect();
    let from: Vec<_> = base.components().collect();
    let same_drive = matches!(parts.first(), Some(Component::Prefix(drive))
        if !system.is_some_and(|system| drive.as_os_str().eq_ignore_ascii_case(system)))
        && parts.first() == from.first();
    if !same_drive && !folder.starts_with(base) {
        return folder.to_owned();
    }
    let common = parts.iter().zip(&from).take_while(|(a, b)| a == b).count();
    let names: Vec<_> = std::iter::repeat_n("..".as_ref(), from.len() - common)
        .chain(parts[common..].iter().map(|part| part.as_os_str()))
        .collect();
    if names.is_empty() {
        return ".".into();
    }
    // A forward slash is read on every system.
    names.join("/".as_ref()).into()
}

/// The folder a saved path means to a program in `base`.
fn resolve(saved: &Path, base: &Path) -> PathBuf {
    if saved.has_root() || matches!(saved.components().next(), Some(Component::Prefix(_))) {
        return saved.to_owned();
    }
    let mut path = base.to_owned();
    for part in saved.components() {
        match part {
            Component::ParentDir => {
                path.pop();
            }
            Component::Normal(name) => path.push(name),
            _ => {}
        }
    }
    path
}

impl Settings {
    fn kept(&self) -> MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the settings in `directory`, and keeps them there from now on. A
    /// damaged file is renamed rather than overwritten.
    pub fn load(&self, directory: &Path, base: Option<PathBuf>) {
        let file = directory.join(FILE);
        let mut kept = self.kept();
        kept.base = base;
        kept.damaged = false;
        kept.stored = Stored::default();
        kept.file = Some(file.clone());
        match fs::read(&file) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(stored) => kept.stored = stored,
                Err(_) => {
                    kept.damaged = true;
                    if fs::rename(&file, file.with_extension("json.damaged")).is_err() {
                        kept.file = None;
                    }
                }
            },
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                kept.damaged = true;
                kept.file = None;
            }
        }
    }

    pub fn folders(&self) -> Vec<PathBuf> {
        let kept = self.kept();
        let folders = kept.stored.folders.iter();
        match &kept.base {
            Some(base) => folders.map(|folder| resolve(folder, base)).collect(),
            None => folders.cloned().collect(),
        }
    }

    pub fn set_folders(&self, folders: &[PathBuf]) -> Result<(), String> {
        let mut kept = self.kept();
        kept.stored.folders = match &kept.base {
            Some(base) => {
                let system = std::env::var_os("SystemDrive");
                folders
                    .iter()
                    .map(|folder| relative(folder, base, system.as_deref()))
                    .collect()
            }
            None => folders.to_vec(),
        };
        save(&kept)
    }

    fn set_preferences(&self, mut preferences: Preferences) -> Result<(), String> {
        preferences.lock_minutes = preferences.lock_minutes.clamp(1, 60);
        let mut kept = self.kept();
        kept.stored.preferences = preferences;
        save(&kept)
    }
}

fn save(kept: &Kept) -> Result<(), String> {
    let Some(file) = &kept.file else {
        return Err("The settings could not be read, so they are not saved.".into());
    };
    let failed = |e: std::io::Error| format!("cannot save the settings: {e}");
    if let Some(directory) = file.parent() {
        fs::create_dir_all(directory).map_err(failed)?;
    }
    let bytes = serde_json::to_vec_pretty(&kept.stored).map_err(|e| e.to_string())?;
    plico_core::replace_with(file, |out| {
        out.write_all(&bytes)
            .map_err(|e| plico_core::Error::Io(format!("cannot save the settings: {e}")))
    })
    .map_err(|e| e.to_string())
}

#[derive(Serialize)]
pub struct Shown {
    preferences: Preferences,
    file: Option<PathBuf>,
    portable: bool,
    damaged: bool,
}

#[tauri::command]
pub fn settings(settings: State<'_, Settings>) -> Shown {
    let kept = settings.kept();
    Shown {
        preferences: kept.stored.preferences.clone(),
        file: kept.file.clone(),
        portable: kept.base.is_some(),
        damaged: kept.damaged,
    }
}

#[tauri::command]
pub fn set_preferences(
    settings: State<'_, Settings>,
    preferences: Preferences,
) -> Result<(), String> {
    settings.set_preferences(preferences)
}

/// Gives the page what was remembered.
pub fn open(settings: &Settings, access: &Access, directory: &Path, base: Option<PathBuf>) {
    settings.load(directory, base);
    access.set_vaults(settings.folders());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_and_preferences_are_remembered() {
        let directory = tempfile::tempdir().unwrap();
        let data = directory.path().join("data");
        let first = Settings::default();
        first.load(&data, None);
        first.set_folders(&["one".into(), "two".into()]).unwrap();
        first
            .set_preferences(Preferences {
                authority: "https://tsa.example".into(),
                lock_minutes: 500,
                hide_names: true,
            })
            .unwrap();

        let second = Settings::default();
        second.load(&data, None);
        assert_eq!(
            second.folders(),
            [PathBuf::from("one"), PathBuf::from("two")]
        );
        let preferences = second.kept().stored.preferences.clone();
        assert_eq!(preferences.authority, "https://tsa.example");
        assert!(preferences.lock_minutes == 60 && preferences.hide_names);
    }

    #[test]
    fn a_damaged_file_is_set_aside() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join(FILE);
        fs::write(&file, b"{ not json").unwrap();
        let settings = Settings::default();
        settings.load(directory.path(), None);
        assert!(settings.kept().damaged && settings.folders().is_empty());
        settings.set_folders(&["one".into()]).unwrap();
        let aside = file.with_extension("json.damaged");
        assert_eq!(fs::read(aside).unwrap(), b"{ not json");
    }

    #[test]
    fn a_portable_program_remembers_folders_beside_it_wherever_it_is() {
        let base = Path::new("/stick/app");
        let system = Some(OsStr::new("C:"));
        let saved = relative(Path::new("/stick/app/plicos/a"), base, system);
        assert_eq!(saved, Path::new("plicos/a"));
        assert_eq!(
            resolve(&saved, Path::new("/other/app")),
            Path::new("/other/app/plicos/a")
        );
        assert_eq!(relative(base, base, system), Path::new("."));
        let outside = Path::new("/home/plicos");
        assert_eq!(relative(outside, base, system), outside);
        if cfg!(windows) {
            let other = Path::new(r"c:\Users\Documents");
            assert_eq!(relative(other, Path::new(r"C:\Downloads"), system), other);
            let saved = relative(Path::new(r"E:\Documents"), Path::new(r"E:\Plico"), system);
            assert_eq!(saved, Path::new("../Documents"));
            assert_eq!(
                resolve(&saved, Path::new(r"F:\Plico")),
                Path::new(r"F:\Documents")
            );
        }
    }
}
