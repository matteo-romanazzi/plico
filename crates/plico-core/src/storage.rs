//! Saving to disk, for clients that have file paths. Writes go through a
//! temporary file beside the target, so a failure leaves no half-written file.

use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use tempfile::NamedTempFile;

use crate::Error;
use crate::package::{FileInfo, Sink};

/// Fails if something is already at `path`. For checking early, before asking
/// the user for anything; [`save_new`] refuses to overwrite either way.
pub fn ensure_absent(path: &Path) -> Result<(), Error> {
    if path.exists() {
        return Err(Error::Io(format!("{} already exists", path.display())));
    }
    Ok(())
}

/// Writes a new file. Never overwrites.
pub fn save_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    write_with(path, false, |out| {
        out.write_all(bytes)
            .map_err(|e| Error::Io(format!("cannot write {}: {e}", path.display())))
    })
}

/// Writes a file, replacing what is there.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    write_with(path, true, |out| {
        out.write_all(bytes)
            .map_err(|e| Error::Io(format!("cannot write {}: {e}", path.display())))
    })
}

/// Gives `write` a writer for a new file at `path` and keeps the file only if
/// it succeeds. Never overwrites. For output too large to hold in memory, such
/// as a bundle.
pub fn write_new<T>(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> Result<T, Error>,
) -> Result<T, Error> {
    write_with(path, false, write)
}

/// Like [`write_new`], but replaces what is at `path`. `write` may read the old
/// file, but must close it before returning: Windows cannot replace an open
/// file.
pub fn replace_with<T>(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> Result<T, Error>,
) -> Result<T, Error> {
    write_with(path, true, write)
}

fn write_with<T>(
    target: &Path,
    overwrite: bool,
    write: impl FnOnce(&mut dyn Write) -> Result<T, Error>,
) -> Result<T, Error> {
    let failed = |e: std::io::Error| Error::Io(format!("cannot write {}: {e}", target.display()));
    let directory = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let temporary = NamedTempFile::new_in(directory).map_err(failed)?;
    let mut out = BufWriter::with_capacity(1 << 20, temporary.as_file());
    let result = write(&mut out)?;
    out.flush().map_err(failed)?;
    drop(out);
    temporary.as_file().sync_all().map_err(failed)?;
    let persisted = if overwrite {
        temporary.persist(target)
    } else {
        temporary.persist_noclobber(target)
    };
    persisted.map_err(|e| failed(e.error))?;
    Ok(result)
}

/// Fails unless `name` can be given to a file or folder on every system.
fn check_new_name(name: &str) -> Result<(), Error> {
    let bad = name.is_empty()
        || name.starts_with('.')
        || name.ends_with(['.', ' '])
        || name.contains(|c: char| c.is_control() || r#"/\:*?"<>|"#.contains(c));
    if bad {
        return Err(Error::Io(format!(
            "{name:?} cannot be a name: leave out / \\ : * ? \" < > | and do not start or end \
             with a dot"
        )));
    }
    Ok(())
}

/// Makes a folder called `name` inside `parent`, which must not have one.
pub fn create_folder(parent: &Path, name: &str) -> Result<PathBuf, Error> {
    check_new_name(name)?;
    let path = parent.join(name);
    std::fs::create_dir(&path)
        .map_err(|e| Error::Io(format!("cannot make {}: {e}", path.display())))?;
    Ok(path)
}

/// Gives the file or folder at `path` another name where it is. Never
/// overwrites.
pub fn rename(path: &Path, name: &str) -> Result<PathBuf, Error> {
    check_new_name(name)?;
    let target = path.with_file_name(name);
    // A change of case only finds itself on file systems that ignore it.
    let same = path
        .file_name()
        .and_then(|old| old.to_str())
        .is_some_and(|old| old.to_lowercase() == name.to_lowercase());
    if !same {
        ensure_absent(&target)?;
    }
    std::fs::rename(path, &target)
        .map_err(|e| Error::Io(format!("cannot rename {}: {e}", path.display())))?;
    Ok(target)
}

/// Whether there is a `.plico` file anywhere in `folder`. Links are not
/// followed.
pub fn holds_bundles(folder: &Path) -> Result<bool, Error> {
    let failed = |e: std::io::Error| Error::Io(format!("cannot read {}: {e}", folder.display()));
    for entry in std::fs::read_dir(folder).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let path = entry.path();
        let found = if entry.file_type().map_err(failed)?.is_dir() {
            holds_bundles(&path)?
        } else {
            path.extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("plico"))
        };
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Deletes a file, or a folder with all that is in it, for good. A folder with
/// a bundle anywhere in it is refused: each is deleted on its own. A link is
/// removed without touching what it points to.
pub fn delete(path: &Path) -> Result<(), Error> {
    let failed = |e: std::io::Error| Error::Io(format!("cannot delete {}: {e}", path.display()));
    if std::fs::symlink_metadata(path).map_err(failed)?.is_dir() {
        if holds_bundles(path)? {
            return Err(Error::Io(format!(
                "{} still holds plicos: delete them one by one first",
                path.display()
            )));
        }
        std::fs::remove_dir_all(path).map_err(failed)
    } else {
        std::fs::remove_file(path).map_err(failed)
    }
}

/// The path of a stored name inside `folder`. Names come from the bundle, so
/// anything that could land elsewhere is refused.
fn inside(folder: &Path, name: &str) -> Result<PathBuf, Error> {
    let mut parts = Path::new(name).components();
    let plain = matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(part)), None) if part == name
    );
    // On Windows a colon names a drive or a hidden stream of another file.
    if !plain || (cfg!(windows) && name.contains(':')) {
        return Err(Error::Io(format!("unsafe file name {name:?}")));
    }
    Ok(folder.join(name))
}

/// Writes the files of a bundle into a folder, as they are read.
///
/// The bytes are not trusted until the whole bundle has been checked, so they
/// go to temporary files, and [`Extractor::commit`] gives them their names. If
/// it is not called, nothing is left behind. Never overwrites: if any name is
/// taken, nothing is written.
pub(crate) struct Extractor {
    folder: PathBuf,
    created_folder: bool,
    pending: Vec<(PathBuf, NamedTempFile)>,
    from_others: bool,
}

impl Extractor {
    pub fn new(folder: &Path) -> Self {
        Self {
            folder: folder.to_owned(),
            created_folder: false,
            pending: Vec::new(),
            from_others: false,
        }
    }

    /// Marks the files as downloaded, so that Windows warns before running one.
    /// For what someone else sent.
    pub fn marked_as_downloaded(mut self) -> Self {
        self.from_others = true;
        self
    }

    /// Names the files and returns their paths.
    pub fn commit(mut self) -> Result<Vec<PathBuf>, Error> {
        let mut paths = Vec::new();
        for (path, temporary) in std::mem::take(&mut self.pending) {
            temporary
                .as_file()
                .sync_all()
                .map_err(|e| Error::Io(format!("cannot write {}: {e}", path.display())))?;
            temporary
                .persist_noclobber(&path)
                .map_err(|e| Error::Io(format!("cannot write {}: {}", path.display(), e.error)))?;
            if self.from_others {
                mark_as_downloaded(&path);
            }
            paths.push(path);
        }
        self.created_folder = false;
        Ok(paths)
    }
}

/// Windows' "mark of the web". Best effort: only NTFS keeps it.
fn mark_as_downloaded(path: &Path) {
    if cfg!(windows) {
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        let _ = std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
    }
}

impl Sink for Extractor {
    fn begin(&mut self, files: &[FileInfo]) -> Result<(), Error> {
        let paths = files
            .iter()
            .map(|file| inside(&self.folder, &file.name))
            .collect::<Result<Vec<_>, _>>()?;
        paths.iter().try_for_each(|path| ensure_absent(path))?;
        let failed = |e: std::io::Error| {
            Error::Io(format!("cannot write in {}: {e}", self.folder.display()))
        };
        self.created_folder = !self.folder.exists();
        std::fs::create_dir_all(&self.folder).map_err(failed)?;
        for path in paths {
            let temporary = NamedTempFile::new_in(&self.folder).map_err(failed)?;
            self.pending.push((path, temporary));
        }
        Ok(())
    }

    fn data(&mut self, index: usize, bytes: &[u8]) -> Result<(), Error> {
        let (path, temporary) = &mut self.pending[index];
        temporary
            .write_all(bytes)
            .map_err(|e| Error::Io(format!("cannot write {}: {e}", path.display())))
    }
}

impl Drop for Extractor {
    fn drop(&mut self) {
        // Delete the temporary files, then the folder if this made it and it is
        // empty.
        self.pending.clear();
        if self.created_folder {
            let _ = std::fs::remove_dir(&self.folder);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(name: &str) -> FileInfo {
        FileInfo {
            name: name.into(),
            size: 1,
        }
    }

    fn extract(folder: &Path, files: &[(&str, &[u8])]) -> Result<Vec<PathBuf>, Error> {
        let mut extractor = Extractor::new(folder);
        let infos: Vec<_> = files.iter().map(|(name, _)| info(name)).collect();
        extractor.begin(&infos)?;
        for (index, (_, data)) in files.iter().enumerate() {
            extractor.data(index, data)?;
        }
        extractor.commit()
    }

    #[test]
    fn extracts_into_a_new_folder_all_or_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("out");
        extract(&folder, &[("a", b"1"), ("b", b"2")]).unwrap();
        assert_eq!(std::fs::read(folder.join("b")).unwrap(), b"2");
        // "b" exists, so "c" is not written either.
        assert!(extract(&folder, &[("c", b"3"), ("b", b"4")]).is_err());
        assert!(!folder.join("c").exists());
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);
    }

    #[test]
    fn nothing_is_left_if_the_files_are_never_committed() {
        let directory = tempfile::tempdir().unwrap();
        let folder = directory.path().join("out");
        let mut extractor = Extractor::new(&folder);
        extractor.begin(&[info("a")]).unwrap();
        extractor.data(0, b"1").unwrap();
        assert!(folder.exists());
        drop(extractor);
        assert!(!folder.exists(), "the folder it made is removed");

        // A folder that was there already stays, empty.
        std::fs::create_dir(&folder).unwrap();
        let mut extractor = Extractor::new(&folder);
        extractor.begin(&[info("a")]).unwrap();
        drop(extractor);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn files_from_others_are_marked_as_downloaded() {
        let directory = tempfile::tempdir().unwrap();
        let mut extractor = Extractor::new(directory.path()).marked_as_downloaded();
        extractor.begin(&[info("a")]).unwrap();
        extractor.data(0, b"1").unwrap();
        let path = extractor.commit().unwrap().remove(0);
        let mark = std::fs::read_to_string(format!("{}:Zone.Identifier", path.display())).unwrap();
        assert!(mark.contains("ZoneId=3"));
        assert_eq!(std::fs::read(path).unwrap(), b"1");
    }

    #[test]
    fn refuses_names_that_leave_the_folder() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["..", ".", "", "a/b", "/etc", "a/"] {
            assert!(
                Extractor::new(directory.path())
                    .begin(&[info(name)])
                    .is_err(),
                "{name}"
            );
        }
        if cfg!(windows) {
            for name in ["C:x", "a:stream", "..\\x"] {
                assert!(
                    Extractor::new(directory.path())
                        .begin(&[info(name)])
                        .is_err(),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn folders_are_made_and_renamed_without_overwriting() {
        let directory = tempfile::tempdir().unwrap();
        let folder = create_folder(directory.path(), "Flat").unwrap();
        assert!(create_folder(directory.path(), "Flat").is_err());
        for bad in ["", "..", ".hidden", "a/b", "a\\b", "C:", "a?", "end."] {
            assert!(create_folder(directory.path(), bad).is_err(), "{bad}");
        }

        std::fs::write(folder.join("a"), b"a").unwrap();
        std::fs::write(folder.join("b"), b"b").unwrap();
        assert!(rename(&folder.join("a"), "b").is_err());
        assert_eq!(std::fs::read(folder.join("b")).unwrap(), b"b");
        let renamed = rename(&folder.join("a"), "A").unwrap();
        assert_eq!(std::fs::read(renamed).unwrap(), b"a");
        assert!(rename(&folder, "Home").unwrap().join("b").exists());
    }

    #[test]
    fn deletes_a_file_or_a_folder_with_what_is_in_it() {
        let directory = tempfile::tempdir().unwrap();
        let folder = create_folder(directory.path(), "Flat").unwrap();
        std::fs::write(folder.join("a"), b"a").unwrap();
        std::fs::write(folder.join("b"), b"b").unwrap();
        delete(&folder.join("a")).unwrap();
        assert!(folder.join("b").exists());
        let inner = create_folder(&folder, "Inner").unwrap();
        std::fs::write(inner.join("c.PLICO"), b"c").unwrap();
        assert!(delete(&folder).is_err() && folder.join("b").exists());
        delete(&inner.join("c.PLICO")).unwrap();
        delete(&folder).unwrap();
        assert!(!folder.exists() && delete(&folder).is_err());
    }

    #[test]
    fn save_new_never_overwrites() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("a");
        save_new(&path, b"first").unwrap();
        assert!(ensure_absent(&path).is_err());
        assert!(save_new(&path, b"second").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        replace(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
    }

    #[test]
    fn a_failed_write_leaves_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("a");
        let result: Result<(), Error> = write_new(&path, |out| {
            out.write_all(b"half").unwrap();
            Err(Error::Encrypt)
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
}
