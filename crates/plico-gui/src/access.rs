//! What the page may reach on disk: the vaults, and what the user picked in a
//! dialog or dropped on the window. The dialogs are opened from this side, so
//! the page cannot grant itself a path. It shows files from strangers, and this
//! limits what a flaw in showing them could touch.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

const REFUSED: &str = "Plico was not given access to that. Choose it again.";

#[derive(Default)]
pub struct Access(Mutex<Granted>);

#[derive(Default)]
struct Granted {
    vaults: Vec<PathBuf>,
    /// Where the list of vaults is kept from one run to the next.
    list: Option<PathBuf>,
    /// Files that may be read.
    files: HashSet<PathBuf>,
    /// Folders that files may be written into.
    folders: HashSet<PathBuf>,
    /// Files that may be written.
    outputs: HashSet<PathBuf>,
}

fn only_if(allowed: bool) -> Result<(), String> {
    allowed.then_some(()).ok_or_else(|| REFUSED.into())
}

/// Whether `path` is `folder` or inside it, going only downwards.
fn within(path: &Path, folder: &Path) -> bool {
    path.strip_prefix(folder).is_ok_and(|rest| {
        rest.components()
            .all(|part| matches!(part, Component::Normal(_)))
    })
}

impl Access {
    fn granted(&self) -> MutexGuard<'_, Granted> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads the vaults kept in `list`, and keeps them there from now on.
    pub fn load(&self, list: PathBuf) {
        let mut granted = self.granted();
        granted.vaults = fs::read(&list)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        granted.list = Some(list);
    }

    pub fn vaults(&self) -> Vec<PathBuf> {
        self.granted().vaults.clone()
    }

    pub fn add_vault(&self, folder: PathBuf) -> Result<(), String> {
        let mut granted = self.granted();
        if !granted.vaults.contains(&folder) {
            granted.vaults.push(folder);
        }
        save(&granted).map_err(|e| format!("cannot remember the folder: {e}"))
    }

    pub fn remove_vault(&self, folder: &Path) -> Result<(), String> {
        let mut granted = self.granted();
        granted.vaults.retain(|vault| vault != folder);
        save(&granted).map_err(|e| format!("cannot forget the folder: {e}"))
    }

    pub fn allow_file(&self, path: &Path) {
        self.granted().files.insert(path.to_owned());
    }

    pub fn allow_folder(&self, path: &Path) {
        self.granted().folders.insert(path.to_owned());
    }

    pub fn allow_output(&self, path: &Path) {
        self.granted().outputs.insert(path.to_owned());
    }

    /// A folder that may be listed: a vault, or one inside a vault.
    pub fn listable(&self, folder: &Path) -> Result<(), String> {
        only_if(
            self.granted()
                .vaults
                .iter()
                .any(|vault| within(folder, vault)),
        )
    }

    /// Something in a vault that may be renamed or deleted: not a vault itself.
    pub fn changeable(&self, path: &Path) -> Result<(), String> {
        let granted = self.granted();
        only_if(
            granted
                .vaults
                .iter()
                .any(|vault| path != vault && within(path, vault))
                && !granted.vaults.iter().any(|vault| within(vault, path)),
        )
    }

    /// A file that may be read: one chosen or dropped, or one in a vault.
    pub fn readable(&self, path: &Path) -> Result<(), String> {
        let granted = self.granted();
        only_if(
            granted.files.contains(path) || granted.vaults.iter().any(|vault| within(path, vault)),
        )
    }

    pub fn writable_folder(&self, folder: &Path) -> Result<(), String> {
        only_if(self.granted().folders.contains(folder))
    }

    pub fn writable_file(&self, path: &Path) -> Result<(), String> {
        only_if(self.granted().outputs.contains(path))
    }
}

fn save(granted: &Granted) -> io::Result<()> {
    let Some(list) = &granted.list else {
        return Ok(());
    };
    if let Some(folder) = list.parent() {
        fs::create_dir_all(folder)?;
    }
    fs::write(list, serde_json::to_vec(&granted.vaults)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_allowed_until_chosen() {
        let access = Access::default();
        let path = Path::new("home/a.plico");
        assert!(access.listable(Path::new("home")).is_err());
        assert!(access.readable(path).is_err());
        assert!(access.writable_folder(Path::new("home")).is_err());
        assert!(access.writable_file(path).is_err());

        access.allow_file(path);
        assert!(access.readable(path).is_ok());
        assert!(access.writable_file(path).is_err());
        assert!(access.readable(Path::new("home/b.plico")).is_err());
    }

    #[test]
    fn a_vault_opens_what_is_inside_it_and_no_more() {
        let access = Access::default();
        access.add_vault("home/vault".into()).unwrap();
        for inside in ["home/vault", "home/vault/a/b.plico"] {
            assert!(access.readable(Path::new(inside)).is_ok(), "{inside}");
        }
        for outside in ["home", "home/vault2/a", "home/vault/../a", "a"] {
            assert!(access.readable(Path::new(outside)).is_err(), "{outside}");
        }
        assert!(access.writable_folder(Path::new("home/vault")).is_err());
        assert!(access.changeable(Path::new("home/vault/a.plico")).is_ok());
        for kept in ["home/vault", "home", "home/vault/../a"] {
            assert!(access.changeable(Path::new(kept)).is_err(), "{kept}");
        }
    }

    #[test]
    fn vaults_are_remembered() {
        let directory = tempfile::tempdir().unwrap();
        let list = directory.path().join("settings/vaults.json");
        let first = Access::default();
        first.load(list.clone());
        first.add_vault("one".into()).unwrap();
        first.add_vault("two".into()).unwrap();
        first.remove_vault(Path::new("one")).unwrap();

        let second = Access::default();
        second.load(list);
        assert_eq!(second.vaults(), [PathBuf::from("two")]);
    }
}
